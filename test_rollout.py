"""Tests for the online RolloutService entry (Unix socket generations).

These tests drive the real entry with the repository's reference worker
module (``rollout_worker_example``), whose prepare stop points and hold
barriers are coordinated through files in ``ROLLOUT_WORKER_DIR``.
"""
from __future__ import annotations

import hashlib
import json
import os
import select
import socket
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

PROJECT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(PROJECT_DIR))

from admission import (  # noqa: E402
    AdmissionDenied,
    Policy,
    Releases,
    RolloutDenied,
    RolloutService,
    proof,
)

CHANNEL = 'edge'
KEY = b'R' * 32
WORKER = 'rollout_worker_example'


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class Client:
    def __init__(self, path: Path, timeout: float = 8.0):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(timeout)
        self.sock.connect(str(path))
        self.reader = self.sock.makefile('rwb')

    def send(self, line: str) -> None:
        self.reader.write((line + '\n').encode('utf-8'))
        self.reader.flush()

    def read_reply(self, timeout: float = 10.0):
        self.sock.settimeout(timeout)
        line = self.reader.readline()
        if not line:
            raise EOFError('connection closed')
        return json.loads(line.decode('utf-8'))

    def ask(self, line: str, timeout: float = 8.0):
        self.send(line)
        return self.read_reply(timeout)

    def readable(self, wait: float = 0.5) -> bool:
        ready, _, _ = select.select([self.sock], [], [], wait)
        return bool(ready)

    def close(self) -> None:
        try:
            self.reader.close()
        except OSError:
            pass
        try:
            self.sock.close()
        except OSError:
            pass


class ValidationTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory(prefix='test-rollout-args-')
        self.root = Path(self._tmp.name)
        self.rel = Releases(self.root / 'db',
                            {CHANNEL: Policy({'b': KEY}, 1)})

    def tearDown(self):
        self._tmp.cleanup()

    def test_denied_is_admission_denied_with_reason(self):
        denied = RolloutDenied('stale_release')
        self.assertIsInstance(denied, AdmissionDenied)
        self.assertEqual(denied.reason, 'stale_release')
        self.assertEqual(str(denied), 'stale_release')

    def test_valid_construction(self):
        svc = RolloutService(self.rel, CHANNEL, self.root / 'sock',
                             'rollout_worker_example')
        self.assertEqual(svc._max_sessions, 2)
        self.assertEqual(svc._ready_timeout, 5.0)

    def test_bad_releases_type(self):
        with self.assertRaises(ValueError):
            RolloutService(object(), CHANNEL, self.root / 's', 'm')

    def test_bad_channel(self):
        for channel in ('', 'x' * 129, 123, None):
            with self.subTest(channel=channel):
                with self.assertRaises(ValueError):
                    RolloutService(self.rel, channel, self.root / 's', 'm')

    def test_bad_worker_module(self):
        for module in ('', 'a' * 129, 'not a module', 'bad-name', 123):
            with self.subTest(module=module):
                with self.assertRaises(ValueError):
                    RolloutService(self.rel, CHANNEL, self.root / 's', module)

    def test_bad_socket_path(self):
        with self.assertRaises(ValueError):
            RolloutService(self.rel, CHANNEL, self.root / ('s' * 120), 'm')
        with self.assertRaises(ValueError):
            RolloutService(self.rel, CHANNEL, self.root / 'no-dir' / 'sock', 'm')
        existing = self.root / 'exists'
        existing.write_text('x')
        with self.assertRaises(ValueError):
            RolloutService(self.rel, CHANNEL, existing, 'm')
        with self.assertRaises(ValueError):
            RolloutService(self.rel, CHANNEL, 12345, 'm')

    def test_bad_max_sessions(self):
        for value in (0, 9, True, False, 1.0, '2', None):
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    RolloutService(self.rel, CHANNEL,
                                   self.root / f's-{type(value).__name__}-{value}',
                                   'm', max_sessions=value)
        for value in (1, 8):
            RolloutService(self.rel, CHANNEL, self.root / f's-ok-{value}',
                           'm', max_sessions=value)

    def test_bad_ready_timeout(self):
        for value in (0.05, 31.0, True, False, float('nan'), float('inf'),
                      '5', None):
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    RolloutService(
                        self.rel, CHANNEL,
                        self.root / f't-{type(value).__name__}-{str(value).replace("/", "_")}',
                        'm', ready_timeout=value)
        for value in (0.1, 30.0, 5):
            RolloutService(self.rel, CHANNEL, self.root / f't-ok-{value}',
                           'm', ready_timeout=value)


class RolloutBehaviorTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory(prefix='test-rollout-')
        self.root = Path(self._tmp.name)
        self.hook = self.root / 'hooks'
        self.hook.mkdir()
        self.sock_path = self.root / 'edge.sock'
        self.db_path = self.root / 'catalog.db'
        self._old_hook_dir = os.environ.get('ROLLOUT_WORKER_DIR')
        self._old_attempt = os.environ.get('ROLLOUT_WORKER_ATTEMPT')
        os.environ['ROLLOUT_WORKER_DIR'] = str(self.hook)
        os.environ['ROLLOUT_WORKER_ATTEMPT'] = 'init'
        self.releases = Releases(
            self.db_path, {CHANNEL: Policy({'builder': KEY}, 1)})

    def tearDown(self):
        if self._old_hook_dir is None:
            os.environ.pop('ROLLOUT_WORKER_DIR', None)
        else:
            os.environ['ROLLOUT_WORKER_DIR'] = self._old_hook_dir
        if self._old_attempt is None:
            os.environ.pop('ROLLOUT_WORKER_ATTEMPT', None)
        else:
            os.environ['ROLLOUT_WORKER_ATTEMPT'] = self._old_attempt
        self._tmp.cleanup()

    # -- helpers -----------------------------------------------------------

    def publish(self, revision: str, body: bytes, name: str | None = None,
                releases: Releases | None = None) -> str:
        rel = releases or self.releases
        artifact = self.root / f'{name or revision}.bin'
        artifact.write_bytes(body)
        rel.publish(CHANNEL, revision, artifact,
                    {'builder': proof(KEY, CHANNEL, revision, sha(body))})
        return sha(body)

    def marker(self, name: str, timeout: float = 10.0):
        path = self.hook / name
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if path.exists():
                try:
                    return json.loads(path.read_text(encoding='utf-8'))
                except json.JSONDecodeError:
                    time.sleep(0.01)
            time.sleep(0.01)
        raise AssertionError(f'marker timeout: {name}')

    def wait_until(self, predicate, timeout: float = 10.0, label: str = ''):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if predicate():
                return
            time.sleep(0.02)
        raise AssertionError(f'condition timeout: {label}')

    def set_attempt(self, attempt: str, mode: str = 'fast'):
        (self.hook / f'mode-{attempt}').write_text(mode, encoding='utf-8')
        os.environ['ROLLOUT_WORKER_ATTEMPT'] = attempt

    def replace_async(self, service: RolloutService):
        box: dict = {}

        def work():
            try:
                box['result'] = service.replace()
            except BaseException as exc:  # noqa: BLE001
                box['error'] = exc

        thread = threading.Thread(target=work, daemon=True)
        thread.start()
        return thread, box

    def pid_alive(self, pid: int) -> bool:
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            return False
        except OSError:
            return True
        return True

    def start_service(self, **kwargs) -> RolloutService:
        kwargs.setdefault('max_sessions', 2)
        kwargs.setdefault('ready_timeout', 10.0)
        return RolloutService(
            self.releases, CHANNEL, str(self.sock_path), WORKER, **kwargs)

    def wait_initial(self) -> int:
        return self.marker('prepared-init.json')['pid']

    # -- tests -------------------------------------------------------------

    def test_start_serve_replace_and_same_identity_short_circuit(self):
        body1 = b'v1-body-' + b'a' * 100
        d1 = self.publish('v1', body1)
        with self.start_service() as svc:
            p0 = self.wait_initial()
            c0 = Client(self.sock_path)
            reply = c0.ask('ping open')
            self.assertEqual(reply['pid'], p0)
            self.assertEqual(reply['digest'], d1)

            # Catalog still equals the current identity: replace is a no-op
            # and must not start another process.
            self.assertEqual(svc.replace(), ('v1', d1))
            self.assertEqual(svc.replace(), ('v1', d1))
            self.assertEqual(c0.ask('ping again')['pid'], p0)
            c0.close()

            body2 = b'v2-body-' + b'b' * 100
            d2 = self.publish('v2', body2)
            self.set_attempt('fast-switch')
            revision, digest = svc.replace()
            self.assertEqual((revision, digest), ('v2', d2))
            p1 = self.marker('prepared-fast-switch.json')['pid']
            self.assertNotEqual(p1, p0)

            c1 = Client(self.sock_path)
            r1 = c1.ask('ping new-gen')
            self.assertEqual(r1['pid'], p1)
            self.assertEqual(r1['digest'], d2)
            c1.close()

        self.assertFalse(self.sock_path.exists())
        self.wait_until(lambda: not self.pid_alive(p0), label='p0 reaped')
        self.wait_until(lambda: not self.pid_alive(p1), label='p1 reaped')

    def test_candidate_exit_reports_prepare_failed_and_old_keeps_serving(self):
        d1 = self.publish('v1', b'old' + b'1' * 50)
        with self.start_service() as svc:
            p0 = self.wait_initial()
            c0 = Client(self.sock_path)
            open_reply = c0.ask('ping c0')
            self.assertEqual(open_reply['pid'], p0)
            self.assertEqual(open_reply['digest'], d1)

            d2 = self.publish('v2', b'new' + b'2' * 50)
            self.set_attempt('fail-exit', mode='block')
            thread, box = self.replace_async(svc)
            entered = self.marker('entered-fail-exit.json')
            pc = entered['pid']
            self.assertEqual(entered['digest'], d2)

            # Three waiting connections with distinct first requests.
            clients = [Client(self.sock_path) for _ in range(3)]
            for i, client in enumerate(clients):
                client.send(f'one req-{i}')
            time.sleep(0.5)
            for client in clients:
                self.assertFalse(client.readable(0.4))

            # Old connection still answered during the prepare window.
            self.assertEqual(c0.ask('ping during')['pid'], p0)

            # At least max_sessions + 1 connected waiters are all connectable.
            extra = Client(self.sock_path)
            extra.send('one req-extra')
            time.sleep(0.2)
            self.assertFalse(extra.readable(0.4))

            (self.hook / 'go-fail-exit').write_text('exit')
            self.marker('exited-fail-exit.json')
            thread.join(15)
            self.assertFalse(thread.is_alive())
            denied = box['error']
            self.assertIsInstance(denied, RolloutDenied)
            self.assertEqual(denied.reason, 'prepare_failed')
            self.wait_until(lambda: not self.pid_alive(pc), label='candidate gone')

            # The original connections each get exactly one old-process reply.
            all_clients = clients + [extra]
            tags = [f'req-{i}' for i in range(3)] + ['req-extra']
            for client, tag in zip(all_clients, tags):
                reply = client.read_reply(timeout=10)
                self.assertEqual(reply['tag'], tag)
                self.assertEqual(reply['pid'], p0)
                client.close()

            # Service is still usable by the old generation.
            self.assertEqual(c0.ask('ping after-failure')['pid'], p0)
            c0.close()

        self.assertFalse(self.sock_path.exists())

    def test_prepare_exception_and_timeout_clean_up_and_propagate(self):
        bad_dir = self.root / 'badworker'
        bad_dir.mkdir()
        (bad_dir / 'bad_prepare_worker.py').write_text(
            'def prepare(channel, revision, digest, data):\n'
            '    raise RuntimeError("prepare boom")\n'
            'def serve(context, conn):\n'
            '    pass\n', encoding='utf-8')
        sys.path.insert(0, str(bad_dir))
        self.publish('v1', b'x' * 16)
        svc = RolloutService(self.releases, CHANNEL, str(self.sock_path),
                             'bad_prepare_worker', ready_timeout=5.0)
        with self.assertRaises(RolloutDenied) as ctx:
            svc.__enter__()
        self.assertEqual(ctx.exception.reason, 'prepare_failed')
        self.assertFalse(self.sock_path.exists())

        slow_dir = self.root / 'slowworker'
        slow_dir.mkdir()
        (slow_dir / 'slow_prepare_worker.py').write_text(
            'import time\n'
            'def prepare(channel, revision, digest, data):\n'
            '    time.sleep(30)\n'
            'def serve(context, conn):\n'
            '    pass\n', encoding='utf-8')
        sys.path.insert(0, str(slow_dir))
        sock2 = self.root / 'slow.sock'
        svc2 = RolloutService(self.releases, CHANNEL, str(sock2),
                              'slow_prepare_worker', ready_timeout=0.3)
        start = time.monotonic()
        with self.assertRaises(RolloutDenied) as ctx2:
            svc2.__enter__()
        self.assertLess(time.monotonic() - start, 5.0)
        self.assertEqual(ctx2.exception.reason, 'prepare_timeout')
        self.assertFalse(sock2.exists())

    def test_stale_release_same_revision_different_body(self):
        d1 = self.publish('v1', b'v1-' + b'a' * 80)
        with self.start_service() as svc:
            p0 = self.wait_initial()
            c0 = Client(self.sock_path)
            self.assertEqual(c0.ask('ping c0')['pid'], p0)
            self.assertEqual(c0.ask('ping digest')['digest'], d1)

            d2 = self.publish('v2', b'v2-target-' + b'b' * 80)
            self.set_attempt('stale-block', mode='block')
            thread, box = self.replace_async(svc)
            entered = self.marker('entered-stale-block.json')
            pc = entered['pid']

            other = b'v2-target-' + b'X' * 80
            self.assertEqual(len(other), len(b'v2-target-' + b'b' * 80))
            d2_other = self.publish(
                'v2', other, name='v2-other',
                releases=Releases(self.db_path,
                                  {CHANNEL: Policy({'builder': KEY}, 1)}))
            self.assertNotEqual(d2, d2_other)

            waiting = Client(self.sock_path)
            waiting.send('one stale-wait')
            time.sleep(0.4)

            (self.hook / 'go-stale-block').write_text('proceed')
            thread.join(15)
            self.assertFalse(thread.is_alive())
            denied = box['error']
            self.assertIsInstance(denied, RolloutDenied)
            self.assertEqual(denied.reason, 'stale_release')
            self.wait_until(lambda: not self.pid_alive(pc),
                            label='stale cand reaped')

            reply = waiting.read_reply(timeout=10)
            self.assertEqual(reply['pid'], p0)
            self.assertEqual(reply['tag'], 'stale-wait')
            waiting.close()

            # Retry against the current catalog body -> admitted.
            self.set_attempt('stale-retry', mode='fast')
            revision, digest = svc.replace()
            self.assertEqual((revision, digest), ('v2', d2_other))
            p1 = self.marker('prepared-stale-retry.json')['pid']
            c1 = Client(self.sock_path)
            r1 = c1.ask('ping retry')
            self.assertEqual(r1['pid'], p1)
            self.assertEqual(r1['digest'], d2_other)
            c1.close()
            self.assertEqual(c0.ask('ping old-still')['pid'], p0)
            c0.close()

        self.assertFalse(self.sock_path.exists())

    def test_draining_rejects_third_switch_but_current_keeps_serving(self):
        body1, body2, body3 = b'gen1' * 20, b'gen2' * 20, b'gen3' * 20
        d1 = self.publish('v1', body1)
        with self.start_service() as svc:
            p0 = self.wait_initial()
            c0 = Client(self.sock_path)
            self.assertEqual(c0.ask('ping hold-old')['pid'], p0)

            d2 = self.publish('v2', body2)
            self.set_attempt('drain-2', mode='fast')
            revision, digest = svc.replace()
            self.assertEqual((revision, digest), ('v2', d2))
            p1 = self.marker('prepared-drain-2.json')['pid']
            self.assertIsNotNone(svc._draining)
            self.assertEqual(svc._draining.pid, p0)

            # v3 appears while the v1 generation is still draining with c0.
            d3 = self.publish('v3', body3)
            with self.assertRaises(RolloutDenied) as ctx:
                svc.replace()
            self.assertEqual(ctx.exception.reason, 'draining')

            # Current v2 generation keeps serving.
            c1 = Client(self.sock_path)
            self.assertEqual(c1.ask('ping current')['pid'], p1)
            c1.close()

            # Closing the old connection lets the draining generation exit.
            c0.close()
            self.wait_until(lambda: svc._draining is None, timeout=12,
                            label='old drain reaped')
            self.wait_until(lambda: not self.pid_alive(p0), label='p0 gone')

            # A further switch to the catalog's v3 identity is allowed.
            self.set_attempt('drain-3', mode='fast')
            revision, digest = svc.replace()
            self.assertEqual((revision, digest), ('v3', d3))
            p2 = self.marker('prepared-drain-3.json')['pid']
            c2 = Client(self.sock_path)
            self.assertEqual(c2.ask('ping v3')['pid'], p2)
            c2.close()

        self.assertFalse(self.sock_path.exists())

    def test_session_cap_blocks_until_slot_released(self):
        self.publish('v1', b'cap-body' * 20)
        with self.start_service(max_sessions=2) as svc:
            p0 = self.wait_initial()
            c0 = Client(self.sock_path)
            c0.ask('ping permanent')  # occupies one slot for the whole test

            hold = Client(self.sock_path)
            hold.send('hold cap-barrier')
            self.marker('hold-entered-cap-barrier.json')
            self.wait_until(lambda: svc._total_active() == 2, label='cap full')

            waiting = Client(self.sock_path)
            waiting.send('ping cap-wait')
            time.sleep(0.3)
            self.assertFalse(waiting.readable(0.5))
            self.assertGreaterEqual(len(svc._pending), 1)

            (self.hook / 'hold-go-cap-barrier').write_text('go')
            held = hold.read_reply(timeout=10)
            self.assertEqual(held['held'], 'cap-barrier')
            hold.close()
            reply = waiting.read_reply(timeout=10)
            self.assertEqual(reply['pid'], p0)
            waiting.close()
            c0.close()

    def test_first_start_stale_cleans_listener_and_process(self):
        self.publish('v1', b'stale-start' * 10)
        (self.hook / 'mode-init').write_text('block', encoding='utf-8')
        svc = self.start_service(ready_timeout=10.0)
        errors: list = []

        def enter():
            try:
                svc.__enter__()
            except BaseException as exc:  # noqa: BLE001
                errors.append(exc)

        thread = threading.Thread(target=enter, daemon=True)
        thread.start()
        entered = self.marker('entered-init.json')
        pc = entered['pid']
        self.publish('v1', b'stale-start-DIFFERENT', name='v1-other')
        (self.hook / 'go-init').write_text('proceed', encoding='utf-8')
        thread.join(15)
        self.assertFalse(thread.is_alive())
        self.assertEqual(len(errors), 1)
        self.assertIsInstance(errors[0], RolloutDenied)
        self.assertEqual(errors[0].reason, 'stale_release')
        self.assertFalse(self.sock_path.exists())
        self.wait_until(lambda: not self.pid_alive(pc),
                        label='start candidate cleaned')


if __name__ == '__main__':
    unittest.main(verbosity=2)
