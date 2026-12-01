import hashlib
import io
import json
import os
import sqlite3
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from admission import (
    AdmissionDenied, DeltaDenied, Policy, Releases, proof, validate_offer,
)

PAGE = 4096
KEYS = {'builder': b'B' * 32, 'reviewer': b'R' * 32, 'backup': b'Z' * 32}


def sha(data):
    return hashlib.sha256(data).hexdigest()


def artifact(size, seed):
    return bytes((i * seed + 11) & 0xFF for i in range(size))


class PageSource:
    def __init__(self, page, chunk=None, fail=False, log=None):
        self._data = page if page is not None else b''
        self._pos = 0
        self._chunk = chunk or len(self._data)
        self._fail = fail
        self._log = log
        self.reads = 0

    def read(self, n):
        self.reads += 1
        if self._log is not None:
            self._log.append(n)
        if self._fail:
            raise OSError('source gone')
        if self._pos >= len(self._data):
            return b''
        take = min(n, self._chunk, len(self._data) - self._pos)
        out = self._data[self._pos:self._pos + take]
        self._pos += take
        return out


class DeltaTestBase(unittest.TestCase):
    def setUp(self):
        self._tmp = TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.db = self.root / 'catalog.db'
        self.work = self.root / 'work'
        self.work.mkdir()
        self.channel = 'edge'

    def tearDown(self):
        self._tmp.cleanup()

    def make_offer(self, base, target, pages, *, base_rev='base-v1', target_rev='target-v1',
                   signers=('builder', 'reviewer'), target_digest_override=None):
        size = len(base)
        return {
            'channel': self.channel,
            'base_revision': base_rev,
            'target_revision': target_rev,
            'base_digest': sha(base),
            'target_digest': target_digest_override or sha(target),
            'size': size,
            'pages': {p: sha(target[p * PAGE:(p + 1) * PAGE]) for p in pages},
            'attestations': {n: proof(KEYS[n], self.channel, target_rev, sha(target))
                             for n in signers},
        }

    def publish_base(self, base, revision='base-v1', signer='builder', threshold=1):
        path = self.root / 'base.bin'
        path.write_bytes(base)
        releases = Releases(self.db, {self.channel: Policy(KEYS, threshold)})
        releases.publish(self.channel, revision, path,
                         {signer: proof(KEYS[signer], self.channel, revision, sha(base))})
        return releases

    def target_for(self, base, pages, seed=0x5A):
        target = bytearray(base)
        for p in pages:
            target[p * PAGE:(p + 1) * PAGE] = bytes(
                (seed ^ (p * 31 + i * 17)) & 0xFF for i in range(PAGE))
        return bytes(target)

    def receive_pages(self, releases, offer, target, pages, *, chunk=13, order=None):
        order = order if order is not None else pages
        pieces = [(p, PageSource(target[p * PAGE:(p + 1) * PAGE], chunk=chunk)) for p in order]
        return releases.receive_delta(offer, pieces, work_dir=self.work)


class ValidationTests(DeltaTestBase):
    def test_offer_shape_rejects_bad_arguments(self):
        base = artifact(32 * PAGE, 7)
        target = self.target_for(base, [2, 5])
        offer = self.make_offer(base, target, [2, 5])
        validate_offer(offer)  # sanity

        bad_size = dict(offer, size=True)
        with self.assertRaises(ValueError):
            validate_offer(bad_size)
        with self.assertRaises(ValueError):
            validate_offer(dict(offer, size=4095))
        with self.assertRaises(ValueError):
            validate_offer(dict(offer, size=PAGE * 3 + 1))
        with self.assertRaises(ValueError):
            validate_offer(dict(offer, base_digest='A' * 64))
        with self.assertRaises(ValueError):
            validate_offer(dict(offer, target_digest=('0' * 63) + 'g'))
        with self.assertRaises(ValueError):
            validate_offer(dict(offer, channel='x' * 129))
        with self.assertRaises(ValueError):
            validate_offer(dict(offer, target_revision='é' * 65))  # >128 utf8 bytes

        big_pages = {p: '0' * 64 for p in range(17)}
        with self.assertRaises(ValueError):
            validate_offer(dict(offer, pages=big_pages))
        illegal_page = dict(offer['pages'])
        illegal_page[999] = '0' * 64
        with self.assertRaises(ValueError):
            validate_offer(dict(offer, pages=illegal_page))
        bool_key_pages = {True: '0' * 64}
        with self.assertRaises(ValueError):
            validate_offer(dict(offer, pages=bool_key_pages))

        big_atts = {f's{i}': '0' * 64 for i in range(33)}
        with self.assertRaises(ValueError):
            validate_offer(dict(offer, attestations=big_atts))
        with self.assertRaises(ValueError):
            validate_offer(dict(offer, attestations={'': '0' * 64}))
        with self.assertRaises(ValueError):
            validate_offer(dict(offer, attestations={'n' * 129: '0' * 64}))
        with self.assertRaises(ValueError):
            validate_offer({'not': 'offer'})

    def test_piece_arguments(self):
        base = artifact(32 * PAGE, 7)
        target = self.target_for(base, [2])
        offer = self.make_offer(base, target, [2], signers=('builder',))
        self.publish_base(base)
        rel = Releases(self.db, {self.channel: Policy(KEYS, 1)})
        good = PageSource(target[2 * PAGE:3 * PAGE])
        with self.assertRaises(ValueError):
            rel.receive_delta(offer, [(2, good), (2, good)], work_dir=self.work)
        with self.assertRaises(ValueError):
            rel.receive_delta(offer, [(3, good)], work_dir=self.work)
        with self.assertRaises(ValueError):
            rel.receive_delta(offer, [('2', good)], work_dir=self.work)
        with self.assertRaises(ValueError):
            rel.receive_delta(offer, [('x', good)], work_dir=self.work)
        with self.assertRaises(ValueError):
            rel.receive_delta(offer, [(2, good)] * 17, work_dir=self.work)
        with self.assertRaises(ValueError):
            rel.receive_delta(offer, [(2, good)], work_dir=self.root / 'missing')

    def test_identity_key_order_independent(self):
        base = artifact(16 * PAGE, 3)
        target = self.target_for(base, [1, 10])
        offer_a = self.make_offer(base, target, [1, 10])
        pages_reordered = {10: offer_a['pages'][10], 1: offer_a['pages'][1]}
        atts_reordered = {'reviewer': offer_a['attestations']['reviewer'],
                          'builder': offer_a['attestations']['builder']}
        offer_b = dict(offer_a, pages=pages_reordered, attestations=atts_reordered)
        self.assertEqual(validate_offer(offer_a)[0], validate_offer(offer_b)[0])


class HappyPathTests(DeltaTestBase):
    def test_full_delta_restart_and_idempotent_activation(self):
        base = artifact(64 * PAGE, 11)
        pages = [3, 12, 40]
        target = self.target_for(base, pages)
        offer = self.make_offer(base, target, pages, signers=('builder', 'reviewer', 'backup'))
        self.publish_base(base)
        rel = Releases(self.db, {self.channel: Policy(KEYS, 3)})

        # First process/call confirms two pages out of order with short reads.
        first = rel.receive_delta(
            offer,
            [(pages[2], PageSource(target[pages[2] * PAGE:(pages[2] + 1) * PAGE], chunk=7)),
             (pages[0], PageSource(target[pages[0] * PAGE:(pages[0] + 1) * PAGE], chunk=19))],
            work_dir=self.work)
        self.assertEqual(first, (3, 40))

        # A "restart": a brand-new Releases instance queries progress (empty).
        reopened = Releases(self.db, {self.channel: Policy(KEYS, 3)})
        self.assertEqual(reopened.receive_delta(offer, [], work_dir=self.work), (3, 40))

        # Re-listing a confirmed page never touches its source.
        untouched = PageSource(b'')
        self.assertEqual(
            reopened.receive_delta(offer, [(40, untouched)], work_dir=self.work), (3, 40))
        self.assertEqual(untouched.reads, 0)

        # Deliver the remaining page.
        result = reopened.receive_delta(
            offer, [(pages[1], PageSource(target[pages[1] * PAGE:(pages[1] + 1) * PAGE], chunk=5))],
            work_dir=self.work)
        self.assertEqual(result, tuple(sorted(pages)))

        rev, digest = reopened.activate_delta(offer, work_dir=self.work)
        self.assertEqual((rev, digest), ('target-v1', sha(target)))

        # Fresh independent instance, no offer/work_dir knowledge: ordinary read.
        fresh = Releases(self.db, {self.channel: Policy(KEYS, 3)})
        self.assertEqual(fresh.read(self.channel), ('target-v1', target))

        # Idempotent retry re-verifies with the current policy.
        again = Releases(self.db, {self.channel: Policy(KEYS, 3)})
        self.assertEqual(again.activate_delta(offer, work_dir=self.work), ('target-v1', sha(target)))

        # A policy that cannot validate the stored three endorsements fails,
        # both on the idempotent path and without consuming anything.
        revoked = {'builder': KEYS['builder'], 'reviewer': KEYS['reviewer'], 'backup': b'X' * 32}
        strict = Releases(self.db, {self.channel: Policy(revoked, 3)})
        with self.assertRaises(AdmissionDenied):
            strict.activate_delta(offer, work_dir=self.work)
        self.assertEqual(fresh.read(self.channel), ('target-v1', target))

        # Pending progress was consumed; discard is now False.
        self.assertFalse(reopened.discard_delta(offer, work_dir=self.work))

    def test_other_channels_unaffected(self):
        base_a = artifact(8 * PAGE, 1)
        target_a = self.target_for(base_a, [2])
        offer_a = self.make_offer(base_a, target_a, [2], signers=('builder',))
        rel = Releases(self.db, {self.channel: Policy(KEYS, 1),
                                'other': Policy(KEYS, 1)})
        path_a = self.root / 'a.bin'
        path_a.write_bytes(base_a)
        rel.publish(self.channel, 'base-v1', path_a,
                    {'builder': proof(KEYS['builder'], self.channel, 'base-v1', sha(base_a))})
        other = self.root / 'o.bin'
        other.write_bytes(b'other-channel-bytes')
        rel.publish('other', 'o1', other,
                    {'builder': proof(KEYS['builder'], 'other', 'o1', sha(b'other-channel-bytes'))})
        rel.receive_delta(offer_a, [(2, PageSource(target_a[2 * PAGE:3 * PAGE]))],
                         work_dir=self.work)
        rel.activate_delta(offer_a, work_dir=self.work)
        self.assertEqual(rel.read(self.channel)[1], target_a)
        self.assertEqual(rel.read('other'), ('o1', b'other-channel-bytes'))


class ConflictStaleDiscardTests(DeltaTestBase):
    def test_transfer_conflict_keeps_original_progress(self):
        base = artifact(32 * PAGE, 7)
        target = self.target_for(base, [2, 5])
        offer = self.make_offer(base, target, [2, 5])
        self.publish_base(base)
        rel = Releases(self.db, {self.channel: Policy(KEYS, 1)})
        rel.receive_delta(offer, [(2, PageSource(target[2 * PAGE:3 * PAGE]))],
                          work_dir=self.work)
        other = dict(offer, target_digest=sha(b'different-target'))
        with self.assertRaises(DeltaDenied) as cm:
            rel.receive_delta(other, [], work_dir=self.work)
        self.assertEqual(cm.exception.reason, 'transfer_conflict')
        self.assertIsNone(cm.exception.page)
        self.assertEqual(rel.receive_delta(offer, [], work_dir=self.work), (2,))

    def test_stale_base_after_independent_publish(self):
        base = artifact(32 * PAGE, 7)
        pages = [2, 5]
        target = self.target_for(base, pages)
        offer = self.make_offer(base, target, pages)
        rel = self.publish_base(base)
        self.receive_pages(rel, offer, target, pages)

        replacement = bytes((b ^ 0x55) for b in base)
        rep_path = self.root / 'rep.bin'
        rep_path.write_bytes(replacement)
        rel.publish(self.channel, 'base-v1', rep_path,
                    {'builder': proof(KEYS['builder'], self.channel, 'base-v1', sha(replacement))})

        with self.assertRaises(DeltaDenied) as cm:
            rel.activate_delta(offer, work_dir=self.work)
        self.assertEqual(cm.exception.reason, 'stale_base')
        with self.assertRaises(DeltaDenied) as cm:
            rel.receive_delta(offer, [], work_dir=self.work)
        self.assertEqual(cm.exception.reason, 'stale_base')
        self.assertEqual(rel.read(self.channel), ('base-v1', replacement))

        self.assertTrue(rel.discard_delta(offer, work_dir=self.work))
        self.assertFalse(rel.discard_delta(offer, work_dir=self.work))
        self.assertEqual(rel.read(self.channel), ('base-v1', replacement))

    def test_discard_wrong_identity_is_false(self):
        base = artifact(16 * PAGE, 2)
        target = self.target_for(base, [1])
        offer = self.make_offer(base, target, [1], signers=('builder',))
        self.publish_base(base)
        rel = Releases(self.db, {self.channel: Policy(KEYS, 1)})
        other = dict(offer, target_revision='other-name',
                     attestations={'builder': proof(KEYS['builder'], self.channel, 'other-name',
                                                    offer['target_digest'])})
        self.assertFalse(rel.discard_delta(other, work_dir=self.work))
        rel.receive_delta(offer, [(1, PageSource(target[PAGE:2 * PAGE]))], work_dir=self.work)
        self.assertTrue(rel.discard_delta(offer, work_dir=self.work))
        self.assertEqual(rel.read(self.channel)[1], base)


class PageFailureTests(DeltaTestBase):
    def _setup_one_page(self):
        base = artifact(16 * PAGE, 9)
        target = self.target_for(base, [4])
        offer = self.make_offer(base, target, [4], signers=('builder',))
        self.publish_base(base)
        rel = Releases(self.db, {self.channel: Policy(KEYS, 1)})
        return base, target, offer, rel

    def test_bad_digest_reports_page_and_keeps_prior(self):
        base, target, offer, rel = self._setup_one_page()
        good_other = self.target_for(base, [2])
        # Confirm page 2 is not in this offer; instead use a two-page offer.
        pages = [2, 4]
        offer = self.make_offer(base, target if False else self.target_for(base, pages), pages,
                                signers=('builder',))
        rel.receive_delta(offer, [(2, PageSource(
            self.target_for(base, pages)[2 * PAGE:3 * PAGE], chunk=10))], work_dir=self.work)
        bad_page = base[4 * PAGE:5 * PAGE]  # equal length, wrong content
        with self.assertRaises(DeltaDenied) as cm:
            rel.receive_delta(offer, [(4, PageSource(bad_page, chunk=9))], work_dir=self.work)
        self.assertEqual(cm.exception.reason, 'page_mismatch')
        self.assertEqual(cm.exception.page, 4)
        self.assertEqual(rel.receive_delta(offer, [], work_dir=self.work), (2,))
        self.assertEqual(rel.read(self.channel)[1], base)

    def test_early_eof_and_extra_bytes(self):
        base, target, offer, rel = self._setup_one_page()
        short = target[4 * PAGE:4 * PAGE + 100]
        with self.assertRaises(DeltaDenied) as cm:
            rel.receive_delta(offer, [(4, PageSource(short))], work_dir=self.work)
        self.assertEqual((cm.exception.reason, cm.exception.page), ('page_mismatch', 4))

        class ExtraSource(PageSource):
            def read(self, n):
                if self._pos >= len(self._data):
                    return b'X'  # one trailing byte after the page
                return super().read(n)

        with self.assertRaises(DeltaDenied) as cm:
            rel.receive_delta(offer, [(4, ExtraSource(target[4 * PAGE:5 * PAGE]))],
                              work_dir=self.work)
        self.assertEqual(cm.exception.reason, 'page_mismatch')

    def test_source_oserror(self):
        base, target, offer, rel = self._setup_one_page()
        with self.assertRaises(DeltaDenied) as cm:
            rel.receive_delta(offer, [(4, PageSource(None, fail=True))], work_dir=self.work)
        self.assertEqual(cm.exception.reason, 'source_error')
        self.assertEqual(cm.exception.page, 4)
        self.assertIsInstance(cm.exception.__cause__, OSError)
        self.assertEqual(rel.receive_delta(offer, [], work_dir=self.work), ())


class ActivationGuardTests(DeltaTestBase):
    def test_incomplete_then_complete(self):
        base = artifact(32 * PAGE, 4)
        pages = [1, 7]
        target = self.target_for(base, pages)
        offer = self.make_offer(base, target, pages, signers=('builder',))
        self.publish_base(base)
        rel = Releases(self.db, {self.channel: Policy(KEYS, 1)})
        rel.receive_delta(offer, [(1, PageSource(target[PAGE:2 * PAGE]))], work_dir=self.work)
        with self.assertRaises(DeltaDenied) as cm:
            rel.activate_delta(offer, work_dir=self.work)
        self.assertEqual(cm.exception.reason, 'incomplete')
        rel.receive_delta(offer, [(7, PageSource(target[7 * PAGE:8 * PAGE]))], work_dir=self.work)
        self.assertEqual(rel.activate_delta(offer, work_dir=self.work), ('target-v1', sha(target)))

    def test_target_mismatch_when_claimed_digest_wrong(self):
        channel2 = 'edge2'
        base = artifact(32 * PAGE, 4)
        pages = [1, 7]
        target = self.target_for(base, pages)
        # Page digests are correct, but the claimed full-target digest is not.
        bad_offer = {
            'channel': channel2,
            'base_revision': 'base-v1',
            'target_revision': 'target-v1',
            'base_digest': sha(base),
            'target_digest': sha(b'claimed-other-target'),
            'size': len(base),
            'pages': {p: sha(target[p * PAGE:(p + 1) * PAGE]) for p in pages},
            'attestations': {'builder': proof(KEYS['builder'], channel2, 'target-v1', sha(target))},
        }
        path = self.root / 'base2.bin'
        path.write_bytes(base)
        rel = Releases(self.db, {channel2: Policy(KEYS, 1)})
        rel.publish(channel2, 'base-v1', path,
                    {'builder': proof(KEYS['builder'], channel2, 'base-v1', sha(base))})
        rel.receive_delta(
            bad_offer,
            [(p, PageSource(target[p * PAGE:(p + 1) * PAGE])) for p in pages],
            work_dir=self.work)
        with self.assertRaises(DeltaDenied) as cm:
            rel.activate_delta(bad_offer, work_dir=self.work)
        self.assertEqual(cm.exception.reason, 'target_mismatch')
        self.assertEqual(rel.receive_delta(bad_offer, [], work_dir=self.work), tuple(sorted(pages)))
        self.assertEqual(rel.read(channel2)[1], base)

    def test_before_commit_sees_old_and_callback_error_propagates(self):
        base = artifact(16 * PAGE, 6)
        pages = [3]
        target = self.target_for(base, pages)
        offer = self.make_offer(base, target, pages, signers=('builder',))
        self.publish_base(base)
        rel = Releases(self.db, {self.channel: Policy(KEYS, 1)})
        rel.receive_delta(offer, [(3, PageSource(target[3 * PAGE:4 * PAGE]))], work_dir=self.work)
        calls = []

        def before_commit():
            calls.append('called')
            old = Releases(self.db, {self.channel: Policy(KEYS, 1)})
            self.assertEqual(old.read(self.channel), ('base-v1', base))
            raise OSError('callback boom')

        with self.assertRaises(OSError):
            rel.activate_delta(offer, work_dir=self.work, before_commit=before_commit)
        self.assertEqual(calls, ['called'])
        self.assertEqual(rel.read(self.channel), ('base-v1', base))
        self.assertEqual(rel.receive_delta(offer, [], work_dir=self.work), (3,))
        # Retry without callback succeeds.
        self.assertEqual(rel.activate_delta(offer, work_dir=self.work),
                         ('target-v1', sha(target)))

    def test_legacy_format_database_without_meta_tables(self):
        # A database produced by the original baseline catalog format.
        base = artifact(16 * PAGE, 8)
        tag = proof(KEYS['builder'], self.channel, 'base-v1', sha(base))
        conn = sqlite3.connect(self.db)
        conn.execute('CREATE TABLE active (channel TEXT PRIMARY KEY, revision TEXT NOT NULL, '
                     'contents BLOB NOT NULL, proofs TEXT NOT NULL)')
        conn.execute('INSERT INTO active VALUES (?,?,?,?)',
                     (self.channel, 'base-v1', base, json.dumps({'builder': tag})))
        conn.commit()
        conn.close()

        rel = Releases(self.db, {self.channel: Policy(KEYS, 1)})
        self.assertEqual(rel.read(self.channel), ('base-v1', base))
        pages = [2]
        target = self.target_for(base, pages)
        offer = self.make_offer(base, target, pages, signers=('builder',))
        rel.receive_delta(offer, [(2, PageSource(target[2 * PAGE:3 * PAGE]))], work_dir=self.work)
        rel.activate_delta(offer, work_dir=self.work)
        self.assertEqual(Releases(self.db, {self.channel: Policy(KEYS, 1)}).read(self.channel),
                         ('target-v1', target))


class BudgetTests(DeltaTestBase):
    def test_sampled_total_under_384_kib(self):
        base = artifact(1 << 20, 7)
        pages = [64, 65, 185, 186, 187]
        target = self.target_for(base, pages)
        offer = self.make_offer(base, target, pages,
                                signers=('builder', 'reviewer', 'backup'))
        self.publish_base(base, threshold=1)

        ck = sqlite3.connect(self.db)
        ck.execute('PRAGMA wal_checkpoint(TRUNCATE)').fetchone()
        ck.close()
        baseline_main = self.db.stat().st_size
        pinned = sqlite3.connect(self.db)
        pinned.execute('BEGIN')
        pinned.execute('SELECT revision FROM active').fetchone()

        samples = []

        def sample(point):
            wal = Path(str(self.db) + '-wal')
            wal_bytes = wal.stat().st_size if wal.exists() else 0
            growth = max(0, self.db.stat().st_size - baseline_main)
            work_bytes = sum(f.stat().st_size for f in self.work.rglob('*') if f.is_file())
            total = wal_bytes + growth + work_bytes
            samples.append((point, total))
            rev, data = pinned.execute(
                'SELECT revision, contents FROM active WHERE channel=?', (self.channel,)).fetchone()
            self.assertEqual((rev, data), ('base-v1', base))

        rel = Releases(self.db, {self.channel: Policy(KEYS, 3)})
        order = [187, 64, 185, 65, 186]

        def after_confirm(p):
            sample(f'confirm:{p}')

        rel.receive_delta(
            offer,
            [(p, PageSource(target[p * PAGE:(p + 1) * PAGE], chunk=13)) for p in order],
            work_dir=self.work, after_confirm=after_confirm)
        sample('after_receive')

        def before_commit():
            sample('before_commit')

        rev, dig = rel.activate_delta(offer, work_dir=self.work, before_commit=before_commit)
        self.assertEqual((rev, dig), ('target-v1', sha(target)))
        sample('after_commit')
        pinned.close()
        peak = max(total for _point, total in samples)
        self.assertLessEqual(peak, 384 * 1024, samples)


if __name__ == '__main__':
    unittest.main(verbosity=2)
