import hashlib
import json
import os
import sqlite3
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from admission import (
    MAX_BYTES,
    BatchDenied,
    Policy,
    Releases,
    proof,
)

PAGE = 4096
CHUNK = 64 * 1024


def sha(data):
    return hashlib.sha256(data).hexdigest()


def pattern_bytes(size, seed):
    block = bytes((i * 37 + seed * 13 + 5) & 0xFF for i in range(PAGE))
    repeats, tail = divmod(size, PAGE)
    return block * repeats + block[:tail]


class RecordingSink:
    """Private transaction sink with incremental hashing and call counts."""

    def __init__(self, work_dir=None, *, on_first_write=None,
                 fail_write_channel=None, write_exc=None,
                 fail_commit=False, commit_exc=None, checkpoint_db=None):
        self.work_dir = Path(work_dir) if work_dir is not None else None
        self.on_first_write = on_first_write
        self.fail_write_channel = fail_write_channel
        self.write_exc = write_exc or RuntimeError('injected write failure')
        self.fail_commit = fail_commit
        self.commit_exc = commit_exc or RuntimeError('injected commit failure')
        self.checkpoint_db = checkpoint_db
        self.write_calls = 0
        self.commit_calls = 0
        self.abort_calls = 0
        self.receipt = None
        self.published = None
        self.ckpt_rows = []
        self.work_samples = []
        self._first = True
        self._hashers = {}
        self._counts = {}
        self.segments = {}

    def _sample_work(self, point):
        if self.work_dir is None:
            return
        total = 0
        for path in self.work_dir.rglob('*'):
            if path.is_file():
                total += path.stat().st_size
        self.work_samples.append((point, total))

    def write(self, channel, offset, data):
        self.write_calls += 1
        if not isinstance(data, bytes) or not data or len(data) > CHUNK:
            raise AssertionError('write segment must be nonempty bytes <= 64 KiB')
        if offset != self._counts.get(channel, 0):
            raise AssertionError(f'non-contiguous offset for {channel}: {offset}')
        if self._first:
            self._first = False
            self._sample_work('first_write')
            if self.on_first_write is not None:
                self.on_first_write(self)
        if channel == self.fail_write_channel:
            raise self.write_exc
        hasher = self._hashers.setdefault(channel, hashlib.sha256())
        hasher.update(data)
        self._counts[channel] = self._counts.get(channel, 0) + len(data)
        self.segments[channel] = self.segments.get(channel, 0) + 1

    def commit(self, receipt):
        self._sample_work('commit')
        self.commit_calls += 1
        if self.checkpoint_db is not None:
            conn = sqlite3.connect(self.checkpoint_db)
            try:
                row = conn.execute('PRAGMA wal_checkpoint(TRUNCATE)').fetchone()
                self.ckpt_rows.append(tuple(row))
            finally:
                conn.close()
        if self.fail_commit:
            raise self.commit_exc
        for channel, revision, digest, size, signers in receipt:
            assert self._counts.get(channel, 0) == size, (channel, self._counts, size)
            if size:
                assert self._hashers[channel].hexdigest() == digest, channel
            else:
                assert channel not in self._hashers
        self.receipt = receipt
        self.published = receipt

    def abort(self):
        self.abort_calls += 1
        self._sample_work('abort')
        self._hashers.clear()
        self._counts.clear()
        self.segments.clear()
        self.published = None

    def received(self, channel):
        return self._counts.get(channel, 0)


class BatchTestBase(unittest.TestCase):
    def setUp(self):
        self._tmp = TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.db = self.root / 'catalog.db'
        self.work = self.root / 'work'
        self.work.mkdir()

    def tearDown(self):
        self._tmp.cleanup()

    def make_releases(self, policies, db=None):
        return Releases(db or self.db, policies)

    def publish_artifact(self, rel, channel, revision, data, named_keys):
        path = self.root / f'{channel}-{revision}-{len(data)}-{os.getpid()}.bin'
        path.write_bytes(data)
        rel.publish(
            channel, revision, path,
            {name: proof(key, channel, revision, sha(data))
             for name, key in named_keys.items()})
        return path

    def assert_work_empty(self):
        leftovers = [p for p in self.work.rglob('*') if p.is_file()]
        self.assertEqual(leftovers, [])


class ArgumentValidationTests(BatchTestBase):
    def test_channel_range_and_shape(self):
        rel = self.make_releases({})
        sink = RecordingSink()
        with self.assertRaises(ValueError):
            rel.read_batch([], sink, work_dir=self.work)
        with self.assertRaises(ValueError):
            rel.read_batch([f'c{i:02d}' for i in range(65)], sink, work_dir=self.work)
        with self.assertRaises(ValueError):
            rel.read_batch([''], sink, work_dir=self.work)
        with self.assertRaises(ValueError):
            rel.read_batch(['x' * 129], sink, work_dir=self.work)
        with self.assertRaises(ValueError):
            rel.read_batch(['alpha', 'alpha'], sink, work_dir=self.work)
        with self.assertRaises(ValueError):
            rel.read_batch('alpha', sink, work_dir=self.work)
        with self.assertRaises(ValueError):
            rel.read_batch([123], sink, work_dir=self.work)
        self.assertEqual(sink.write_calls, 0)
        self.assertEqual(sink.abort_calls, 0)

    def test_work_dir_must_exist(self):
        rel = self.make_releases({})
        with self.assertRaises(ValueError):
            rel.read_batch(['a'], RecordingSink(), work_dir=self.root / 'missing')
        file_dir = self.root / 'a-file'
        file_dir.write_bytes(b'x')
        with self.assertRaises(ValueError):
            rel.read_batch(['a'], RecordingSink(), work_dir=file_dir)

    def test_policy_signer_limit_and_name_length(self):
        keys = {f's{i:02d}': bytes([i + 1]) * 32 for i in range(33)}
        policy = Policy(keys, 1)
        self.assertEqual(len(policy._keys), 33)
        rel = self.make_releases({'c': policy})
        self.publish_artifact(rel, 'c', 'v1', b'data', {'s00': keys['s00']})
        with self.assertRaises(ValueError):
            rel.read_batch(['c'], RecordingSink(), work_dir=self.work)

        long_name = 'n' * 129
        bad_policy = Policy({long_name: b'L' * 32}, 1)
        rel2 = self.make_releases({'c': bad_policy}, db=self.root / 'db2')
        self.publish_artifact(rel2, 'c', 'v1', b'data', {long_name: b'L' * 32})
        with self.assertRaises(ValueError):
            rel2.read_batch(['c'], RecordingSink(), work_dir=self.work)

    def test_record_endorsement_limit(self):
        key = b'K' * 32
        rel = self.make_releases({'c': Policy({'s00': key}, 1)}, db=self.root / 'db3')
        # Publish directly with 33 endorsements (publish itself does not cap).
        path = self.root / 'big-evidence.bin'
        path.write_bytes(b'payload')
        evidence = {f's{i:02d}': proof(key, 'c', 'v1', sha(b'payload')) for i in range(33)}
        # The policy only trusts s00; publish verification needs threshold 1
        # and counts only registered names, so the extra tags are ignored.
        rel.publish('c', 'v1', path, evidence)
        with self.assertRaises(ValueError):
            rel.read_batch(['c'], RecordingSink(), work_dir=self.work)


class AllocationTests(BatchTestBase):
    def _scenario_one_catalog(self, gamma_keys):
        k0, k1, k2, k3 = (bytes([v]) * 32 for v in (0x10, 0x20, 0x30, 0x40))
        policies = {
            'alpha': Policy({'a-x': k0, 'a-y': k1, 'a-z': k2}, 1),
            'beta': Policy({'b-alias': k0}, 1),
            'gamma': Policy(gamma_keys, 1),
        }
        rel = self.make_releases(policies)
        self.publish_artifact(rel, 'alpha', 'v1', b'alpha-bytes',
                              {'a-x': k0, 'a-y': k1, 'a-z': k2})
        self.publish_artifact(rel, 'beta', 'v1', b'beta-bytes', {'b-alias': k0})
        return rel, policies, k0, k1, k2, k3

    def test_lex_min_allocation_and_order_independence(self):
        k3 = bytes([0x40]) * 32
        rel, policies, k0, k1, k2, _ = self._scenario_one_catalog({'g-w': k3})
        self.publish_artifact(rel, 'gamma', 'v1', b'gamma-bytes', {'g-w': k3})

        sink = RecordingSink(work_dir=self.work)
        receipt = rel.read_batch(['gamma', 'alpha', 'beta'], sink, work_dir=self.work)
        self.assertEqual([row[0] for row in receipt], ['alpha', 'beta', 'gamma'])
        self.assertEqual(receipt[0][4], ('a-y',))  # a-x shares beta's only key
        self.assertEqual(receipt[1][4], ('b-alias',))
        self.assertEqual(receipt[2][4], ('g-w',))
        self.assertEqual(sink.receipt, receipt)
        self.assertEqual(sink.commit_calls, 1)
        self.assertEqual(sink.abort_calls, 0)
        for channel, revision, digest, size, signers in receipt:
            self.assertEqual((revision, digest, size),
                             ('v1', sha({
                                 'alpha': b'alpha-bytes',
                                 'beta': b'beta-bytes',
                                 'gamma': b'gamma-bytes'}[channel]),
                              len({
                                 'alpha': b'alpha-bytes',
                                 'beta': b'beta-bytes',
                                 'gamma': b'gamma-bytes'}[channel])))
            self.assertEqual(sink.received(channel), size)
        self.assert_work_empty()

        # Input order does not change the result.
        sink2 = RecordingSink(work_dir=self.work)
        receipt2 = rel.read_batch(['beta', 'gamma', 'alpha'], sink2, work_dir=self.work)
        self.assertEqual(receipt2, receipt)

    def test_shared_credential_reports_global_and_no_delivery(self):
        k0 = bytes([0x10]) * 32
        rel, policies, _, _, _, _ = self._scenario_one_catalog({'g-alias': k0})
        # Publish gamma's replacement endorsement through a policy that knows
        # g-alias (same raw key as a-x / b-alias).
        publisher = self.make_releases(
            {'alpha': policies['alpha'], 'beta': policies['beta'],
             'gamma': Policy({'g-alias': k0}, 1)}, db=self.db)
        self.publish_artifact(publisher, 'gamma', 'v1', b'gamma-bytes', {'g-alias': k0})

        # Each channel is individually readable.
        fresh = self.make_releases(
            {'alpha': policies['alpha'], 'beta': policies['beta'],
             'gamma': Policy({'g-alias': k0}, 1)}, db=self.db)
        self.assertEqual(fresh.read('alpha')[1], b'alpha-bytes')
        self.assertEqual(fresh.read('beta')[1], b'beta-bytes')
        self.assertEqual(fresh.read('gamma')[1], b'gamma-bytes')

        sink = RecordingSink(work_dir=self.work)
        with self.assertRaises(BatchDenied) as cm:
            fresh.read_batch(['alpha', 'beta', 'gamma'], sink, work_dir=self.work)
        self.assertEqual(cm.exception.reason, 'shared_credential')
        self.assertIsNone(cm.exception.channel)
        self.assertEqual(sink.write_calls, 0)
        self.assertEqual(sink.commit_calls, 0)
        self.assertEqual(sink.abort_calls, 0)
        self.assertIsNone(sink.published)
        self.assert_work_empty()

    def test_insufficient_signers_locates_first_sorted_channel(self):
        other_key = b'Q' * 32
        other = self.make_releases({'omega': Policy({'o-other': other_key}, 1)},
                                   db=self.root / 'other.db')
        self.publish_artifact(other, 'omega', 'v1', b'omega-bytes', {'o-other': other_key})

        mine = self.make_releases({'omega': Policy({'o-mine': b'M' * 32}, 1)},
                                  db=self.root / 'other.db')
        sink = RecordingSink()
        with self.assertRaises(BatchDenied) as cm:
            mine.read_batch(['omega'], sink, work_dir=self.work)
        self.assertEqual(cm.exception.reason, 'insufficient_signers')
        self.assertEqual(cm.exception.channel, 'omega')
        self.assertEqual(sink.write_calls, 0)
        self.assertEqual(sink.abort_calls, 0)

        # Sorted-first local failure wins over a later missing channel.
        rel = self.make_releases({
            'alpha': Policy({'a': b'A' * 32}, 1),
            'omega': Policy({'o-mine': b'M' * 32}, 1)})
        with self.assertRaises(BatchDenied) as cm:
            rel.read_batch(['omega', 'alpha', 'zzz'], RecordingSink(), work_dir=self.work)
        self.assertEqual(cm.exception.reason, 'missing_channel')
        self.assertEqual(cm.exception.channel, 'alpha')

    def test_missing_policy_and_missing_artifact(self):
        rel = self.make_releases({'alpha': Policy({'a': b'A' * 32}, 1)})
        self.publish_artifact(rel, 'alpha', 'v1', b'a', {'a': b'A' * 32})
        with self.assertRaises(BatchDenied) as cm:
            rel.read_batch(['alpha', 'beta'], RecordingSink(), work_dir=self.work)
        self.assertEqual(cm.exception.reason, 'missing_channel')
        self.assertEqual(cm.exception.channel, 'beta')

        rel2 = self.make_releases({'empty-ch': Policy({'e': b'E' * 32}, 1)},
                                  db=self.root / 'db-empty')
        with self.assertRaises(BatchDenied) as cm:
            rel2.read_batch(['empty-ch'], RecordingSink(), work_dir=self.work)
        self.assertEqual(cm.exception.reason, 'missing_channel')
        self.assertEqual(cm.exception.channel, 'empty-ch')

    def test_threshold_two_keeps_two_slots(self):
        k1, k2, k3 = b'1' * 32, b'2' * 32, b'3' * 32
        policies = {
            'pair': Policy({'p-one': k1, 'p-two': k2}, 2),
            'solo': Policy({'s-one': k3}, 1),
        }
        rel = self.make_releases(policies)
        self.publish_artifact(rel, 'pair', 'v2', b'pair-bytes',
                              {'p-one': k1, 'p-two': k2})
        self.publish_artifact(rel, 'solo', 'v1', b'solo-bytes', {'s-one': k3})
        sink = RecordingSink()
        receipt = rel.read_batch(['solo', 'pair'], sink, work_dir=self.work)
        pair_row = next(row for row in receipt if row[0] == 'pair')
        self.assertEqual(pair_row[4], ('p-one', 'p-two'))
        self.assertEqual(len(pair_row[4]), 2)
        self.assertEqual(sink.commit_calls, 1)

    def test_empty_artifact_has_zero_writes(self):
        key = b'E' * 32
        rel = self.make_releases({'void': Policy({'e': key}, 1)})
        self.publish_artifact(rel, 'void', 'v0', b'', {'e': key})
        sink = RecordingSink()
        receipt = rel.read_batch(['void'], sink, work_dir=self.work)
        self.assertEqual(receipt[0][3], 0)
        self.assertEqual(receipt[0][2], sha(b''))
        self.assertEqual(sink.write_calls, 0)
        self.assertEqual(sink.segments, {})
        self.assertEqual(sink.commit_calls, 1)
        self.assertEqual(sink.published[0][4], ('e',))


class ViewAndConcurrencyTests(BatchTestBase):
    def _build_two_channel_catalog(self):
        ka, kb = b'A' * 32, b'B' * 32
        policies = {'alpha': Policy({'a': ka}, 1), 'beta': Policy({'b': kb}, 1)}
        rel = self.make_releases(policies)
        alpha = pattern_bytes(2 * PAGE, 1)
        beta_old = pattern_bytes(3 * PAGE, 2)
        self.publish_artifact(rel, 'alpha', 'alpha-v1', alpha, {'a': ka})
        self.publish_artifact(rel, 'beta', 'beta-v1', beta_old, {'b': kb})
        return rel, policies, ka, kb, alpha, beta_old

    def test_concurrent_publish_during_first_write_keeps_old_view(self):
        rel, policies, ka, kb, alpha, beta_old = self._build_two_channel_catalog()
        beta_new = bytes((b ^ 0x5A) for b in beta_old)
        ck = sqlite3.connect(self.db)

        def replace_beta(sink):
            publisher = self.make_releases(policies)
            path = self.root / 'beta-new.bin'
            path.write_bytes(beta_new)
            publisher.publish('beta', 'beta-v1', path,
                               {'b': proof(kb, 'beta', 'beta-v1', sha(beta_new))})
            current = Releases(self.db, policies).read('beta')
            self.assertEqual(current, ('beta-v1', beta_new))

        sink = RecordingSink(work_dir=self.work, on_first_write=replace_beta,
                              checkpoint_db=self.db)
        receipt = rel.read_batch(['alpha', 'beta'], sink, work_dir=self.work)
        beta_row = receipt[1]
        self.assertEqual(beta_row[1], 'beta-v1')
        self.assertEqual(beta_row[2], sha(beta_old))
        self.assertEqual(beta_row[3], len(beta_old))
        self.assertEqual(sink._hashers['beta'].hexdigest(), sha(beta_old))
        self.assertEqual(sink.ckpt_rows[0][0], 0)  # busy == 0
        self.assertEqual(ck.execute('PRAGMA wal_checkpoint(TRUNCATE)').fetchone()[0], 0)
        ck.close()
        # Ordinary read after the batch sees the replacement.
        self.assertEqual(Releases(self.db, policies).read('beta'),
                         ('beta-v1', beta_new))
        self.assert_work_empty()

    def test_write_failure_aborts_once_and_retry_sees_latest(self):
        rel, policies, ka, kb, alpha, beta_old = self._build_two_channel_catalog()
        beta_v2 = bytes((b ^ 0x11) for b in beta_old)
        write_exc = OSError('disk on fire')

        def replace_beta(sink):
            publisher = self.make_releases(policies)
            path = self.root / 'beta-v2.bin'
            path.write_bytes(beta_v2)
            publisher.publish('beta', 'beta-v1', path,
                               {'b': proof(kb, 'beta', 'beta-v1', sha(beta_v2))})

        sink = RecordingSink(work_dir=self.work, on_first_write=replace_beta,
                              fail_write_channel='beta', write_exc=write_exc)
        with self.assertRaises(OSError) as cm:
            rel.read_batch(['alpha', 'beta'], sink, work_dir=self.work)
        self.assertIs(cm.exception, write_exc)
        self.assertEqual(sink.abort_calls, 1)
        self.assertEqual(sink.commit_calls, 0)
        self.assertIsNone(sink.published)
        self.assert_work_empty()
        row = sqlite3.connect(self.db).execute(
            'PRAGMA wal_checkpoint(TRUNCATE)').fetchone()
        self.assertEqual(row[0], 0)

        # A fresh sink/transaction retries and reads the catalog as it is now.
        retry = RecordingSink(work_dir=self.work)
        receipt = rel.read_batch(['alpha', 'beta'], retry, work_dir=self.work)
        self.assertEqual(receipt[1][2], sha(beta_v2))
        self.assertEqual(retry._hashers['beta'].hexdigest(), sha(beta_v2))
        self.assertEqual(retry.abort_calls, 0)
        self.assert_work_empty()

    def test_commit_failure_aborts_once(self):
        rel, policies, ka, kb, alpha, beta_old = self._build_two_channel_catalog()
        commit_exc = RuntimeError('receiver commit exploded')
        sink = RecordingSink(work_dir=self.work, fail_commit=True, commit_exc=commit_exc)
        with self.assertRaises(RuntimeError) as cm:
            rel.read_batch(['alpha', 'beta'], sink, work_dir=self.work)
        self.assertIs(cm.exception, commit_exc)
        self.assertEqual(sink.commit_calls, 1)
        self.assertEqual(sink.abort_calls, 1)
        self.assertIsNone(sink.published)
        self.assert_work_empty()

    def test_legacy_active_table_and_delta_activated_record(self):
        # Legacy catalog: only the original active table, no meta rows.
        legacy_db = self.root / 'legacy.db'
        key = b'L' * 32
        legacy_data = pattern_bytes(4 * PAGE, 9)
        conn = sqlite3.connect(legacy_db)
        conn.execute('CREATE TABLE active (channel TEXT PRIMARY KEY, revision TEXT NOT NULL, '
                     'contents BLOB NOT NULL, proofs TEXT NOT NULL)')
        conn.execute('INSERT INTO active VALUES (?,?,?,?)',
                     ('legacy', 'v1', legacy_data,
                      json.dumps({'leg': proof(key, 'legacy', 'v1', sha(legacy_data))})))
        conn.commit()
        conn.close()
        legacy_rel = Releases(legacy_db, {'legacy': Policy({'leg': key}, 1)})
        sink = RecordingSink()
        receipt = legacy_rel.read_batch(['legacy'], sink, work_dir=self.work)
        self.assertEqual(receipt[0][2], sha(legacy_data))
        self.assertEqual(sink._hashers['legacy'].hexdigest(), sha(legacy_data))

        # Delta-activated channel (meta row carries revision/proofs).
        from admission import validate_offer  # local import keeps header tidy
        dkey = b'D' * 32
        drel = self.make_releases({'delta-ch': Policy({'d': dkey}, 1)},
                                  db=self.root / 'delta.db')
        base = pattern_bytes(16 * PAGE, 3)
        pages = [2, 9]
        target = bytearray(base)
        for p in pages:
            target[p * PAGE:(p + 1) * PAGE] = bytes(
                (0x5A ^ (p * 31 + i * 17)) & 0xFF for i in range(PAGE))
        target = bytes(target)
        self.publish_artifact(drel, 'delta-ch', 'base-v1', base, {'d': dkey})
        offer = {
            'channel': 'delta-ch', 'base_revision': 'base-v1',
            'target_revision': 'target-v1', 'base_digest': sha(base),
            'target_digest': sha(target), 'size': len(base),
            'pages': {p: sha(target[p * PAGE:(p + 1) * PAGE]) for p in pages},
            'attestations': {'d': proof(dkey, 'delta-ch', 'target-v1', sha(target))},
        }

        class Source:
            def __init__(self, data): self.data, self.pos = data, 0
            def read(self, n):
                if self.pos >= len(self.data): return b''
                out = self.data[self.pos:self.pos + min(n, 13)]
                self.pos += len(out)
                return out

        pieces = [(p, Source(target[p * PAGE:(p + 1) * PAGE])) for p in pages]
        drel.receive_delta(offer, pieces, work_dir=self.work)
        drel.activate_delta(offer, work_dir=self.work)
        dsink = RecordingSink()
        dreceipt = drel.read_batch(['delta-ch'], dsink, work_dir=self.work)
        self.assertEqual(dreceipt[0][1], 'target-v1')
        self.assertEqual(dreceipt[0][2], sha(target))
        self.assertEqual(dsink._hashers['delta-ch'].hexdigest(), sha(target))
        self.assert_work_empty()


class StreamingBudgetTests(BatchTestBase):
    def test_many_one_mib_channels_stream_in_64k_segments(self):
        channel_count = 8
        policies = {}
        artifacts = {}
        for i in range(channel_count):
            ch = f'c{i:02d}'
            key = hashlib.sha256(f'key-{ch}'.encode()).digest()
            policies[ch] = Policy({f'signer-{ch}': key}, 1)
            artifacts[ch] = pattern_bytes(MAX_BYTES, i + 1)
        rel = self.make_releases(policies)
        for i in range(channel_count):
            ch = f'c{i:02d}'
            key = hashlib.sha256(f'key-{ch}'.encode()).digest()
            self.publish_artifact(rel, ch, 'v1', artifacts[ch], {f'signer-{ch}': key})
        sink = RecordingSink(work_dir=self.work)
        receipt = rel.read_batch([f'c{i:02d}' for i in range(channel_count)],
                                  sink, work_dir=self.work)
        self.assertEqual(len(receipt), channel_count)
        for row in receipt:
            ch, rev, digest, size, signers = row
            self.assertEqual(size, MAX_BYTES)
            self.assertEqual(digest, sha(artifacts[ch]))
            self.assertEqual(sink.segments[ch], MAX_BYTES // CHUNK)
            self.assertEqual(sink._hashers[ch].hexdigest(), digest)
        # Every sampled work-dir scan stays at zero (no staging files).
        self.assertTrue(all(total == 0 for _point, total in sink.work_samples))
        self.assert_work_empty()


if __name__ == '__main__':
    unittest.main(verbosity=2)
