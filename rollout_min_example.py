"""Runnable minimal end-to-end example for RolloutService.

Run from the repository directory (where admission.py and
rollout_worker_example.py live)::

    python3 -B rollout_min_example.py

It publishes a signed v1 artifact, starts RolloutService with the reference
worker, then demonstrates:

1. a successful online switch to the current catalog artifact (new PID and
   digest on new connections while the original connection stays on the old
   process);
2. a ``RolloutDenied(reason='stale_release')`` rejection caused by an
   independent publish of the same revision name with different bytes during
   the candidate prepare window -- the waiting connection is still answered
   by the old process;
3. retrying ``replace()`` against the current catalog body and succeeding;
4. clean context exit (workers reaped, socket path removed).

Fixture keys are public synthetic keys; only the standard library is used.
"""
from __future__ import annotations

import hashlib
import json
import os
import socket
import sys
import tempfile
import threading
import time
from pathlib import Path

# Allow ``python3 -I /path/to/rollout_min_example.py`` and running from any
# cwd: admission.py and the worker module live next to this script.
sys.path.insert(0, str(Path(__file__).resolve().parent))

from admission import (  # noqa: E402
    Policy,
    Releases,
    RolloutDenied,
    RolloutService,
    proof,
)

CHANNEL = 'edge'
KEY = b'B' * 32
WORKER_MODULE = 'rollout_worker_example'


def sha(data):
    return hashlib.sha256(data).hexdigest()


def wait_marker(path, timeout=10.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if path.exists():
            return json.loads(path.read_text(encoding='utf-8'))
        time.sleep(0.02)
    raise TimeoutError(f'timed out waiting for {path}')


class Client:
    def __init__(self, path):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(5.0)
        self.sock.connect(str(path))
        self.reader = self.sock.makefile('rwb')

    def ask(self, line):
        self.reader.write((line + '\n').encode('utf-8'))
        self.reader.flush()
        return json.loads(self.reader.readline().decode('utf-8'))

    def send(self, line):
        self.reader.write((line + '\n').encode('utf-8'))
        self.reader.flush()

    def reply(self):
        return json.loads(self.reader.readline().decode('utf-8'))

    def close(self):
        try:
            self.reader.close()
        except OSError:
            pass
        try:
            self.sock.close()
        except OSError:
            pass


def run_replace_in_thread(service):
    box = {}

    def work():
        try:
            box['result'] = service.replace()
        except BaseException as exc:  # noqa: BLE001 - reported to main thread
            box['error'] = exc

    thread = threading.Thread(target=work, daemon=True)
    thread.start()
    return thread, box


def main():
    root = Path(tempfile.mkdtemp(prefix='rollout-min-'))
    db = root / 'catalog.db'
    socket_path = root / 'edge.sock'
    hook_dir = root / 'hooks'
    hook_dir.mkdir()
    # The reference worker reads this hook directory in the forked process.
    os.environ['ROLLOUT_WORKER_DIR'] = str(hook_dir)

    policy = Policy({'builder': KEY}, 1)
    releases = Releases(db, {CHANNEL: policy})

    body_v1 = b'edge-config-v1-' + b'1' * 200
    (root / 'v1.bin').write_bytes(body_v1)
    releases.publish(CHANNEL, 'v1', root / 'v1.bin',
                     {'builder': proof(KEY, CHANNEL, 'v1', sha(body_v1))})

    os.environ['ROLLOUT_WORKER_ATTEMPT'] = 'init'
    with RolloutService(releases, CHANNEL, str(socket_path), WORKER_MODULE,
                        max_sessions=2, ready_timeout=10.0) as service:
        init_marker = wait_marker(hook_dir / 'prepared-init.json')
        old_pid = init_marker['pid']

        old_client = Client(socket_path)
        first = old_client.ask('ping first')
        print(f'[启动] 旧进程 PID={first["pid"]} rev={first["rev"]} '
              f'digest={first["digest"][:16]}')
        assert first['pid'] == old_pid
        assert first['digest'] == sha(body_v1)

        # A newer revision is published before the gated switch attempt.
        body_v2 = b'edge-config-v2-' + b'2' * 200
        (root / 'v2.bin').write_bytes(body_v2)
        releases.publish(CHANNEL, 'v2', root / 'v2.bin',
                        {'builder': proof(KEY, CHANNEL, 'v2', sha(body_v2))})

        # --- Stale rejection: same revision name, different body mid-prepare.
        attempt = 'demo-stale'
        (hook_dir / f'mode-{attempt}').write_text('block', encoding='utf-8')
        os.environ['ROLLOUT_WORKER_ATTEMPT'] = attempt
        thread, box = run_replace_in_thread(service)
        entered = wait_marker(hook_dir / f'entered-{attempt}.json')
        candidate_pid = entered['pid']

        # An independent Releases instance completes a same-revision-name,
        # same-length, different-body re-signed publish while the candidate
        # is stopped inside prepare().
        body_v2_replaced = b'edge-config-v2-' + b'X' * 200
        assert len(body_v2_replaced) == len(body_v2)
        (root / 'v2-replaced.bin').write_bytes(body_v2_replaced)
        independent = Releases(db, {CHANNEL: Policy({'builder': KEY}, 1)})
        independent.publish(
            CHANNEL, 'v2', root / 'v2-replaced.bin',
            {'builder': proof(KEY, CHANNEL, 'v2', sha(body_v2_replaced))})

        # A waiting client sends its first request before the gate opens.
        waiting = Client(socket_path)
        waiting.send('one wait-stale')
        time.sleep(0.25)  # let the control loop accept and park it

        (hook_dir / f'go-{attempt}').write_text('proceed', encoding='utf-8')
        thread.join(timeout=10)
        assert not thread.is_alive()

        denied = box.get('error')
        assert isinstance(denied, RolloutDenied), box
        assert denied.reason == 'stale_release', denied.reason
        current_rev, current_body = independent.read(CHANNEL)
        print(f'[拒绝] candidate PID={candidate_pid} 被拒: '
              f'RolloutDenied.reason={denied.reason}')
        print(f'[目录] 当前实际身份=({current_rev}, {sha(current_body)})')
        assert current_body == body_v2_replaced

        waiting_reply = waiting.reply()
        print(f'[等待连接] 未重连即收到旧进程 PID={waiting_reply["pid"]} '
              f'对 tag={waiting_reply["tag"]} 的答复')
        assert waiting_reply['pid'] == old_pid
        assert waiting_reply['tag'] == 'wait-stale'
        waiting.close()

        # --- Retry against the current catalog body: switch succeeds.
        attempt = 'demo-new'
        (hook_dir / f'mode-{attempt}').write_text('fast', encoding='utf-8')
        os.environ['ROLLOUT_WORKER_ATTEMPT'] = attempt
        revision, digest = service.replace()
        new_marker = wait_marker(hook_dir / f'prepared-{attempt}.json')
        new_pid = new_marker['pid']
        print(f'[换代成功] replace()=({revision}, {digest[:16]}...) '
              f'新进程 PID={new_pid}')
        assert (revision, digest) == ('v2', sha(body_v2_replaced))

        new_client = Client(socket_path)
        new_reply = new_client.ask('ping after-switch')
        print(f'[新连接] 由新进程 PID={new_reply["pid"]} 交付 '
              f'rev={new_reply["rev"]} digest={new_reply["digest"][:16]}')
        assert new_reply['pid'] == new_pid
        assert new_reply['digest'] == digest

        # The original connection stays owned by the old generation.
        old_reply = old_client.ask('ping still-old-connection')
        print(f'[原连接] 换代后答复仍来自旧进程 PID={old_reply["pid"]}')
        assert old_reply['pid'] == old_pid

        new_client.close()
        old_client.close()

    print(f'[退出] with 结束后套接字路径存在? {socket_path.exists()}')
    assert not socket_path.exists()
    print('ROLLOUT MIN EXAMPLE OK')


if __name__ == '__main__':
    main()
