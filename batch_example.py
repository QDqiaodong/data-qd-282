"""Minimal runnable example for Releases.read_batch (multi-channel batch).

Run:  python3 -B batch_example.py

The example builds a small WAL catalog with three channels and one shared HMAC
credential across channels, then shows:

1. a qualified batch: read_batch pins one SQLite view, solves the
   lex-smallest assignment with globally distinct credentials, and streams
   artifacts to ``SpoolSink`` which privately spools bytes to its own files
   with incremental SHA-256; ``commit`` verifies the receipt and publishes
   the spooled files;
2. a shared-credential refusal (``BatchDenied`` with
   reason='shared_credential', channel=None) before any write;
3. a receiver write failure: read_batch propagates the original exception and
   calls ``abort`` exactly once, discarding all private spool bytes.

Only the standard library is used.  Fixture keys are public synthetic keys.
"""
from __future__ import annotations

import hashlib
import json
import tempfile
from pathlib import Path

from admission import BatchDenied, Policy, Releases, proof

PAGE = 4096


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class SpoolSink:
    """Private transactional receiver: spool segments to files, hash incrementally.

    The spool directory is the receiver's own private storage (outside the
    caller's ``work_dir`` quota).  ``commit`` is the only moment bytes become
    visible; ``abort`` removes everything privately collected.
    """

    def __init__(self, private_root: Path, label: str = 'sink'):
        self.label = label
        self.spool = private_root / 'spool'
        self.published = private_root / 'delivered'
        self.spool.mkdir(parents=True, exist_ok=True)
        self.published.mkdir(parents=True, exist_ok=True)
        self._files = {}
        self._hashers = {}
        self._counts = {}
        self.commit_calls = 0
        self.abort_calls = 0
        self.write_calls = 0
        self.receipt = None

    def write(self, channel, offset, data):
        self.write_calls += 1
        assert isinstance(data, bytes) and data and len(data) <= 64 * 1024
        handle = self._files.get(channel)
        if handle is None:
            handle = (self.spool / f'{channel}.part').open('w+b')
            self._files[channel] = handle
            self._hashers[channel] = hashlib.sha256()
            self._counts[channel] = 0
        handle.seek(offset)          # segments are contiguous from offset 0
        handle.write(data)
        self._hashers[channel].update(data)
        self._counts[channel] += len(data)

    def commit(self, receipt):
        self.commit_calls += 1
        # One-shot publication: verify every channel against the receipt, then
        # atomically expose the spooled bytes under the delivered directory.
        manifest = []
        for channel, revision, digest, size, signers in receipt:
            assert self._counts[channel] == size
            assert self._hashers[channel].hexdigest() == digest
            handle = self._files.pop(channel)
            handle.flush()
            handle.close()
            src = self.spool / f'{channel}.part'
            dst = self.published / f'{channel}-{revision}.bin'
            src.replace(dst)        # publish the complete artifact
            manifest.append({'channel': channel, 'revision': revision,
                             'digest': digest, 'size': size, 'signers': list(signers),
                             'file': str(dst)})
        (self.published / 'receipt.json').write_text(json.dumps(manifest, indent=2))
        self.receipt = receipt
        print(f'  [{self.label}] commit 成功并公开 {len(manifest)} 个制品 -> {self.published}')

    def abort(self):
        self.abort_calls += 1
        for handle in self._files.values():
            handle.close()
        self._files.clear()
        self._hashers.clear()
        self._counts.clear()
        for part in self.spool.glob('*.part'):
            part.unlink()
        print(f'  [{self.label}] abort 第 {self.abort_calls} 次：私有暂存已全部丢弃')


class FailingSink(SpoolSink):
    """A sink whose write fails once the later channel starts."""

    def __init__(self, *args, fail_channel, exc, **kwargs):
        super().__init__(*args, **kwargs)
        self.fail_channel = fail_channel
        self.exc = exc

    def write(self, channel, offset, data):
        if channel == self.fail_channel:
            raise self.exc
        super().write(channel, offset, data)


def main():
    root = Path(tempfile.mkdtemp(prefix='batch-example-'))
    db = root / 'catalog.db'
    work = root / 'batch-work'
    work.mkdir()                       # caller-provided dedicated empty work_dir

    k_safe = b'S' * 32                 # a-safe's independent credential
    k_shared = b'X' * 32              # registered as a-shared / b-shared / c-alias
    k_c = b'C' * 32

    # Two qualified channels first: alpha has a safe name and a shared name;
    # beta's only credential is the shared key.
    policies = {
        'alpha': Policy({'a-safe': k_safe, 'a-shared': k_shared}, 1),
        'beta': Policy({'b-shared': k_shared}, 1),
    }
    rel = Releases(db, policies)
    alpha_data = bytes((i * 7 + 3) & 0xFF for i in range(2 * PAGE))  # 8 KiB
    beta_data = b'beta batch payload' * 4
    alpha_path = root / 'alpha.bin'
    beta_path = root / 'beta.bin'
    alpha_path.write_bytes(alpha_data)
    beta_path.write_bytes(beta_data)
    rel.publish('alpha', 'v1', alpha_path, {
        'a-safe': proof(k_safe, 'alpha', 'v1', sha(alpha_data)),
        'a-shared': proof(k_shared, 'alpha', 'v1', sha(alpha_data)),
    })
    rel.publish('beta', 'v1', beta_path,
                {'b-shared': proof(k_shared, 'beta', 'v1', sha(beta_data))})

    print('== 1) 合格批次：乱序请求，字典序最小且凭据互不重复的分配 ==')
    sink = SpoolSink(root / 'receiver', label='ok')
    receipt = rel.read_batch(['beta', 'alpha'], sink, work_dir=work)
    for channel, revision, digest, size, signers in receipt:
        print(f'   {channel:5s} {revision} size={size:6d} '
              f'digest={digest[:16]}… signers={signers}')
    # a-shared would consume beta's only credential, so alpha gets a-safe.
    assert receipt[0][0] == 'alpha' and receipt[0][4] == ('a-safe',)
    assert receipt[1][4] == ('b-shared',)
    assert sink.commit_calls == 1 and sink.abort_calls == 0
    delivered_alpha = sink.published / 'alpha-v1.bin'
    assert delivered_alpha.read_bytes() == alpha_data
    print('   收货方逐段增量哈希验收通过，commit 已一次性公开制品与回执')

    print('== 2) 加入 gamma：其唯一凭据与 beta 相同 -> shared_credential ==')
    gamma_data = b'gamma forces global conflict'
    gamma_path = root / 'gamma.bin'
    gamma_path.write_bytes(gamma_data)
    policies['gamma'] = Policy({'g-alias': k_shared}, 1)
    batch_rel = Releases(db, policies)
    batch_rel.publish(
        'gamma', 'v1', gamma_path,
        {'g-alias': proof(k_shared, 'gamma', 'v1', sha(gamma_data))})

    denied_sink = SpoolSink(root / 'receiver-denied', label='denied')
    try:
        batch_rel.read_batch(['alpha', 'beta', 'gamma'], denied_sink, work_dir=work)
        raise AssertionError('expected BatchDenied')
    except BatchDenied as exc:
        print(f'   收到拒绝：reason={exc.reason} channel={exc.channel}')
        assert exc.reason == 'shared_credential' and exc.channel is None
    # The global solve fails before any write: the fresh sink stays empty and
    # read_batch does not call abort (there was nothing started).
    assert denied_sink.write_calls == 0
    assert list(denied_sink.spool.glob('*.part')) == []
    assert denied_sink.commit_calls == 0 and denied_sink.abort_calls == 0
    print('   拒绝发生在写入前：收货事务未收取任何字节，无可见交付')

    print('== 3) 交付途中收货方 write 失败：原异常上抛且 abort 恰好一次 ==')
    boom = OSError('receiver spool disk full')
    failing = FailingSink(root / 'receiver-fail', label='write-fail',
                          fail_channel='beta', exc=boom)
    try:
        batch_rel.read_batch(['alpha', 'beta'], failing, work_dir=work)
        raise AssertionError('expected the injected OSError')
    except OSError as exc:
        assert exc is boom
        print(f'   原始异常原样传递：{exc}')
    assert failing.abort_calls == 1 and failing.commit_calls == 0
    assert list(failing.spool.glob('*.part')) == []
    print('   abort 后私有暂存为空；调用方换新 sink 重试即可读取当前目录')

    print('work_dir 内容（入口不暂存正文，应无普通文件）：',
          [p.name for p in work.rglob('*') if p.is_file()])
    assert not [p for p in work.rglob('*') if p.is_file()]
    print('example data kept at:', root)
    print('DONE')


if __name__ == '__main__':
    main()
