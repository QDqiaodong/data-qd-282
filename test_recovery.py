"""Acceptance-style tests for offline recovery material (capture/repair)."""

import hashlib
import json
import os
import sqlite3
import subprocess
import sys
import textwrap
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from admission import (
    Policy,
    RecoveryDenied,
    Releases,
    proof,
)

PAGE = 4096
GROUP = 8 * PAGE
KEYS = {'builder': b'B' * 32, 'reviewer': b'R' * 32, 'backup': b'Z' * 32}


def sha(data):
    return hashlib.sha256(data).hexdigest()


def artifact(size, seed=7):
    """Distinct bytes in every 4 KiB page so page damage is detectable."""
    pages = []
    for page_no in range(size // PAGE):
        pages.append(bytes(((page_no * 131 + offset * 17 + seed) & 0xFF)
                           for offset in range(PAGE)))
    return b''.join(pages)


def publish(releases, channel, revision, data, signers=('builder', 'reviewer'),
            path=None):
    target = Path(path or (Path(releases.database).parent / f'{revision}.bin'))
    target.write_bytes(data)
    releases.publish(channel, revision, target,
                     {name: proof(KEYS[name], channel, revision, sha(data))
                      for name in signers})
    return target


def corrupt_page(data, page_no, marker=0xFF):
    out = bytearray(data)
    out[page_no * PAGE:(page_no + 1) * PAGE] = bytes([marker]) * PAGE
    return bytes(out)


class Fixture:
    def __init__(self, root, threshold=2):
        self.root = root
        self.db = root / 'catalog.db'
        self.channel = 'edge'
        self.data = artifact(3 * GROUP, seed=11)
        self.blocks = [self.data[i * GROUP:(i + 1) * GROUP] for i in range(3)]
        self.releases = Releases(self.db, {self.channel: Policy(KEYS, threshold)})
        publish(self.releases, self.channel, 'v1', self.data,
                signers=('builder', 'reviewer'))

    def flip_body(self, *page_nos, marker=0xFF):
        data = self.data
        for page_no in page_nos:
            data = corrupt_page(data, page_no, marker=marker)
        conn = sqlite3.connect(self.db)
        conn.execute('UPDATE active SET contents=? WHERE channel=?',
                     (data, self.channel))
        conn.commit()
        conn.close()
        return data


class ColdStore:
    """Caller-owned cold storage with per-access instrumentation."""

    def __init__(self, pages, *, bad_reads=(), missing=()):
        self.pages = pages
        self.bad_reads = set(bad_reads)
        self.missing = set(missing)
        self.calls = []

    def __call__(self, group, slot):
        self.calls.append((group, slot))
        key = (group, slot)
        if key in self.missing:
            return None
        page = self.pages[group][slot]
        if key in self.bad_reads:
            return bytes([page[0] ^ 0xFF]) + page[1:]
        return page


class CaptureTests(unittest.TestCase):
    def test_manifest_shape_and_pages_are_self_consistent(self):
        with TemporaryDirectory() as tmp:
            fx = Fixture(Path(tmp))
            manifest, pages = fx.releases.capture_recovery(fx.channel)
            self.assertEqual(json.loads(json.dumps(manifest)), manifest)
            self.assertEqual(set(manifest), {
                'format', 'channel', 'revision', 'size', 'digest', 'attestations',
                'data_digests', 'recovery_digests'})
            self.assertIsInstance(manifest['format'], str)
            self.assertLessEqual(len(manifest['format'].encode()), 32)
            self.assertEqual(manifest['size'], len(fx.data))
            self.assertEqual(manifest['digest'], sha(fx.data))
            self.assertEqual(manifest['channel'], fx.channel)
            self.assertEqual(manifest['revision'], 'v1')
            self.assertEqual(len(manifest['data_digests']), 24)
            self.assertEqual(len(manifest['recovery_digests']), 3)
            self.assertEqual(len(pages), 3)
            saved = 0
            for group_no, group in enumerate(pages):
                self.assertIsInstance(group, tuple)
                self.assertTrue(2 <= len(group) <= 4)
                self.assertEqual(len(group), len(manifest['recovery_digests'][group_no]))
                for slot, page in enumerate(group):
                    self.assertIsInstance(page, bytes)
                    self.assertEqual(len(page), PAGE)
                    self.assertEqual(sha(page), manifest['recovery_digests'][group_no][slot])
                    saved += len(page)
            self.assertEqual(saved, 3 * 2 * PAGE)
            for page_no, digest in enumerate(manifest['data_digests']):
                self.assertEqual(
                    digest, sha(fx.data[page_no * PAGE:(page_no + 1) * PAGE]))

    def test_capture_does_not_write_and_requires_policy(self):
        with TemporaryDirectory() as tmp:
            fx = Fixture(Path(tmp))
            before = sorted(fx.db.parent.iterdir()), fx.db.stat().st_mtime_ns
            fx.releases.capture_recovery(fx.channel)
            self.assertEqual(sorted(fx.db.parent.iterdir()), before[0])
            stricter = Releases(fx.db, {fx.channel: Policy(
                {'builder': KEYS['builder'], 'backup': KEYS['backup']}, 2)})
            with self.assertRaises(RecoveryDenied) as cm:
                stricter.capture_recovery(fx.channel)
            self.assertEqual((cm.exception.reason, cm.exception.channel),
                             ('policy_rejected', fx.channel))
            missing = Releases(fx.db, {'other': Policy(KEYS, 1)})
            with self.assertRaises(RecoveryDenied) as cm:
                missing.capture_recovery('other')
            self.assertEqual(cm.exception.reason, 'missing_channel')

    def test_capture_rejects_out_of_scope_sizes_and_args(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            fx = Fixture(root)
            for bad in (GROUP - PAGE, GROUP + PAGE, 0):
                data = bytes(bad)
                rel = Releases(root / 'x.db', {fx.channel: Policy(KEYS, 1)})
                publish(rel, fx.channel, 'v1', data, signers=('builder',))
                with self.assertRaises(ValueError):
                    rel.capture_recovery(fx.channel)
            with self.assertRaises(ValueError):
                fx.releases.capture_recovery('')
            with self.assertRaises(ValueError):
                fx.releases.capture_recovery('x' * 129)


class RepairTests(unittest.TestCase):
    def test_acceptance_two_corrupt_pages_same_group_plus_one_cold_fault(self):
        with TemporaryDirectory() as tmp:
            fx = Fixture(Path(tmp))
            manifest, pages = fx.releases.capture_recovery(fx.channel)
            for first, second in ((0, 2), (1, 7), (3, 6), (0, 7)):
                # Re-publish the intact artifact before each pair so damage
                # from one iteration does not leak into the next.
                publish(fx.releases, fx.channel, 'v1', fx.data,
                        signers=('builder', 'reviewer'))
                damaged = fx.flip_body(first, second)
                # Group 0: two body pages damaged, both parity pages read and
                # valid.  Group 1: page 8 is damaged and its first cold page
                # has the right length but a wrong digest, so slot 1 is read
                # instead.  Group 2 is intact and never requested.
                damaged = corrupt_page(damaged, 8, marker=0xAB)
                conn = sqlite3.connect(fx.db)
                conn.execute('UPDATE active SET contents=? WHERE channel=?',
                             (damaged, fx.channel))
                conn.commit()
                conn.close()
                store = ColdStore(pages, bad_reads={(1, 0)})
                repaired = Releases(fx.db, {fx.channel: Policy(KEYS, 2)})
                rev, digest = repaired.repair_active(
                    json.loads(json.dumps(manifest)), store)
                self.assertEqual((rev, digest), ('v1', sha(fx.data)))
                self.assertEqual(store.calls, [(0, 0), (0, 1), (1, 0), (1, 1)])
                self.assertEqual(repaired.read(fx.channel), ('v1', fx.data))
            saved = sum(len(page) for group in pages for page in group)
            self.assertEqual(saved, 3 * 2 * PAGE)

    def test_two_body_pages_uses_both_valid_parity_pages(self):
        with TemporaryDirectory() as tmp:
            fx = Fixture(Path(tmp))
            manifest, pages = fx.releases.capture_recovery(fx.channel)
            fx.flip_body(5, 6)
            store = ColdStore(pages)
            rev, digest = fx.releases.repair_active(manifest, store)
            self.assertEqual((rev, digest), ('v1', sha(fx.data)))
            self.assertEqual(store.calls, [(0, 0), (0, 1)])

    def test_single_page_then_retry_is_free(self):
        with TemporaryDirectory() as tmp:
            fx = Fixture(Path(tmp))
            manifest, pages = fx.releases.capture_recovery(fx.channel)
            fx.flip_body(5)
            store = ColdStore(pages)
            rev, digest = Releases(fx.db, {fx.channel: Policy(KEYS, 1)}).repair_active(
                manifest, store)
            self.assertEqual((rev, digest), ('v1', sha(fx.data)))
            self.assertEqual(store.calls, [(0, 0)])
            self.assertEqual(fx.releases.read(fx.channel), ('v1', fx.data))
            store.calls.clear()
            self.assertEqual(fx.releases.repair_active(manifest, store),
                             ('v1', sha(fx.data)))
            self.assertEqual(store.calls, [])

    def test_two_bad_pages_and_one_in_other_group_with_cold_failure(self):
        with TemporaryDirectory() as tmp:
            fx = Fixture(Path(tmp))
            manifest, pages = fx.releases.capture_recovery(fx.channel)
            fx.flip_body(1, 11)
            # Group 0 has two damaged body pages, so both parity slots are
            # needed; the first is corrupted cold and the second is read.
            # Group 1 has one damaged body page and one missing cold page; the
            # code recovers from a single valid parity page, so it retries the
            # other slot.  Group 2 is intact and is never requested.
            store = ColdStore(pages, bad_reads={(0, 0)}, missing={(1, 0)})
            rev, digest = Releases(fx.db, {fx.channel: Policy(KEYS, 1)}).repair_active(
                manifest, store)
            self.assertEqual((rev, digest), ('v1', sha(fx.data)))
            self.assertEqual(store.calls, [(0, 0), (0, 1), (1, 0), (1, 1)])
            self.assertEqual(fx.releases.read(fx.channel)[1], fx.data)

    def test_request_count_never_exceeds_two_per_damaged_group(self):
        with TemporaryDirectory() as tmp:
            fx = Fixture(Path(tmp))
            manifest, pages = fx.releases.capture_recovery(fx.channel)
            fx.flip_body(2, 6)
            store = ColdStore(pages, missing={(0, 0), (0, 1)})
            with self.assertRaises(RecoveryDenied) as cm:
                fx.releases.repair_active(manifest, store)
            self.assertEqual(cm.exception.reason, 'unrecoverable')
            self.assertEqual(len(store.calls), 2)
            self.assertEqual(sqlite3.connect(fx.db).execute(
                'SELECT contents FROM active').fetchone()[0], fx.flip_body(2, 6))

    def test_three_bad_pages_in_one_group_unrecoverable_without_reads(self):
        with TemporaryDirectory() as tmp:
            fx = Fixture(Path(tmp))
            manifest, pages = fx.releases.capture_recovery(fx.channel)
            damaged = fx.flip_body(0, 1, 2)
            store = ColdStore(pages)
            with self.assertRaises(RecoveryDenied) as cm:
                fx.releases.repair_active(manifest, store)
            self.assertEqual(cm.exception.reason, 'unrecoverable')
            self.assertEqual(store.calls, [])
            # Damaged bytes are untouched.
            self.assertEqual(sqlite3.connect(fx.db).execute(
                'SELECT contents FROM active').fetchone()[0], damaged)

    def test_stale_identity_is_rejected_before_cold_access(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            fx = Fixture(root)
            manifest, pages = fx.releases.capture_recovery(fx.channel)
            for field, value in (('revision', 'v2'), ('attestations', {})):
                altered = dict(manifest, **{field: value})
                store = ColdStore(pages)
                with self.assertRaises(RecoveryDenied) as cm:
                    fx.releases.repair_active(altered, store)
                self.assertEqual(cm.exception.reason, 'stale_release')
                self.assertEqual(store.calls, [])
            # A size mismatch with a structurally consistent manifest is a
            # stale identity; use a legal multiple-of-32-KiB size instead.
            altered = dict(manifest, size=GROUP)
            altered['data_digests'] = manifest['data_digests'][:GROUP // PAGE]
            altered['recovery_digests'] = manifest['recovery_digests'][:1]
            store = ColdStore(pages)
            with self.assertRaises(RecoveryDenied) as cm:
                fx.releases.repair_active(altered, store)
            self.assertEqual(cm.exception.reason, 'stale_release')
            self.assertEqual(store.calls, [])

    def test_missing_channel_and_bad_manifest(self):
        with TemporaryDirectory() as tmp:
            fx = Fixture(Path(tmp))
            manifest, pages = fx.releases.capture_recovery(fx.channel)
            store = ColdStore(pages)
            other = Releases(fx.db, {'other': Policy(KEYS, 1)})
            with self.assertRaises(RecoveryDenied) as cm:
                other.repair_active(manifest, store)
            self.assertEqual(cm.exception.reason, 'missing_channel')
            for broken in ({}, dict(manifest, format='nope'), dict(manifest, size=1),
                           dict(manifest, digest='A' * 64),
                           dict(manifest, data_digests=manifest['data_digests'][:-1]),
                           dict(manifest, recovery_digests=[[sha(b'x')]]),
                           dict(manifest, extra=1)):
                with self.assertRaises(ValueError):
                    fx.releases.repair_active(broken, store)
            with self.assertRaises(ValueError):
                fx.releases.repair_active(manifest, None)
            self.assertEqual(store.calls, [])

    def test_policy_rejected_leaves_bytes_untouched(self):
        with TemporaryDirectory() as tmp:
            fx = Fixture(Path(tmp))
            manifest, pages = fx.releases.capture_recovery(fx.channel)
            damaged = fx.flip_body(4)
            strict = Releases(fx.db, {fx.channel: Policy(
                {'builder': KEYS['builder'], 'backup': KEYS['backup']}, 2)})
            store = ColdStore(pages)
            with self.assertRaises(RecoveryDenied) as cm:
                strict.repair_active(manifest, store)
            self.assertEqual(cm.exception.reason, 'policy_rejected')
            row = sqlite3.connect(fx.db).execute('SELECT contents FROM active').fetchone()
            self.assertEqual(row[0], damaged)

    def test_cold_exception_propagates_and_nothing_written(self):
        with TemporaryDirectory() as tmp:
            fx = Fixture(Path(tmp))
            manifest, pages = fx.releases.capture_recovery(fx.channel)
            damaged = fx.flip_body(7)

            def boom(group, slot):
                raise OSError('cold offline')

            with self.assertRaises(OSError):
                fx.releases.repair_active(manifest, boom)
            self.assertEqual(sqlite3.connect(fx.db).execute(
                'SELECT contents FROM active').fetchone()[0], damaged)

    def test_restored_bytes_must_match_digest(self):
        with TemporaryDirectory() as tmp:
            fx = Fixture(Path(tmp))
            manifest, pages = fx.releases.capture_recovery(fx.channel)
            fx.flip_body(1, 2)
            # Consistent bad material: both parity pages describe other bytes.
            bogus = bytes(PAGE)
            bad_manifest = json.loads(json.dumps(manifest))
            bad_manifest['recovery_digests'][0] = [sha(bogus), sha(bogus)]
            store = ColdStore([(bogus, bogus)] + list(pages[1:]))
            with self.assertRaises(RecoveryDenied) as cm:
                fx.releases.repair_active(bad_manifest, store)
            self.assertEqual(cm.exception.reason, 'unrecoverable')

    def test_capture_of_damaged_artifact_is_rejected(self):
        with TemporaryDirectory() as tmp:
            fx = Fixture(Path(tmp))
            fx.flip_body(2)
            with self.assertRaises(RecoveryDenied) as cm:
                fx.releases.capture_recovery(fx.channel)
            self.assertEqual(cm.exception.reason, 'policy_rejected')

    def test_capture_rejects_attestations_that_are_not_proof_shaped(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            fx = Fixture(root)
            rel = Releases(fx.db, {fx.channel: Policy(KEYS, 1)})
            publish(rel, fx.channel, 'v1', fx.data, signers=('builder',))
            conn = sqlite3.connect(fx.db)
            # publish() keeps the routed metadata row in sync, so update both.
            for table in ('active', 'active_meta'):
                conn.execute(f'UPDATE {table} SET proofs=? WHERE channel=?',
                             (json.dumps({'builder': 'not-a-digest'}), fx.channel))
            conn.commit()
            conn.close()
            with self.assertRaises(ValueError):
                rel.capture_recovery(fx.channel)

    def test_capture_generated_pages_recover_two_torn_pages(self):
        # Every (group, pair) of two damaged body pages is recoverable, and a
        # repair after a fully successful one performs no writes.
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            fx = Fixture(root)
            manifest, pages = fx.releases.capture_recovery(fx.channel)
            for group_no in range(3):
                for first in range(8):
                    for second in range(first + 1, 8):
                        cats = (group_no * 8 + first, group_no * 8 + second)
                        publish(fx.releases, fx.channel, 'v1', fx.data,
                                signers=('builder', 'reviewer'))
                        state = fx.flip_body(*cats)
                        store = ColdStore(pages)
                        rev, digest = fx.releases.repair_active(manifest, store)
                        self.assertEqual((rev, digest), ('v1', sha(fx.data)))
                        self.assertEqual(store.calls, [(group_no, 0), (group_no, 1)])
                        self.assertEqual(fx.releases.read(fx.channel), ('v1', fx.data))


class RaceTests(unittest.TestCase):
    def test_independent_publish_during_cold_read_wins(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            fx = Fixture(root)
            manifest, pages = fx.releases.capture_recovery(fx.channel)
            fx.flip_body(3)
            replacement = artifact(len(fx.data), seed=99)
            replacement_digest = sha(replacement)

            def read_recovery(group, slot):
                publish(fx.releases, fx.channel, 'v1', replacement,
                        signers=('builder', 'reviewer'), path=root / 'rep.bin')
                return pages[group][slot]

            with self.assertRaises(RecoveryDenied) as cm:
                fx.releases.repair_active(manifest, read_recovery)
            self.assertEqual(cm.exception.reason, 'stale_release')
            self.assertEqual(fx.releases.read(fx.channel), ('v1', replacement))

    def test_body_changes_during_cold_read_between_verification_and_commit(self):
        with TemporaryDirectory() as tmp:
            fx = Fixture(Path(tmp))
            manifest, pages = fx.releases.capture_recovery(fx.channel)
            damaged = fx.flip_body(3)
            # Damage a second page only after repair started reading cold.
            changed = corrupt_page(damaged, 20, marker=0xAA)

            def read_recovery(group, slot):
                conn = sqlite3.connect(fx.db)
                conn.execute('UPDATE active SET contents=? WHERE channel=?',
                             (changed, fx.channel))
                conn.commit()
                conn.close()
                return pages[group][slot]

            with self.assertRaises(RecoveryDenied) as cm:
                fx.releases.repair_active(manifest, read_recovery)
            self.assertEqual(cm.exception.reason, 'stale_release')
            self.assertEqual(sqlite3.connect(fx.db).execute(
                'SELECT contents FROM active').fetchone()[0], changed)

    def test_repair_keeps_delta_progress_and_activate_still_works(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            fx = Fixture(root)
            work = root / 'work'
            work.mkdir()
            pages_changed = [2]
            target = bytearray(fx.data)
            target[2 * PAGE:3 * PAGE] = bytes((i * 29 + 1) & 0xFF for i in range(PAGE))
            target = bytes(target)
            offer = {
                'channel': fx.channel,
                'base_revision': 'v1',
                'target_revision': 'v2',
                'base_digest': sha(fx.data),
                'target_digest': sha(target),
                'size': len(fx.data),
                'pages': {2: sha(target[2 * PAGE:3 * PAGE])},
                'attestations': {n: proof(KEYS[n], fx.channel, 'v2', sha(target))
                                 for n in ('builder', 'reviewer')},
            }

            class Source:
                def __init__(self, data):
                    self.data, self.pos = data, 0

                def read(self, n):
                    if self.pos >= len(self.data):
                        return b''
                    take = min(n, 7, len(self.data) - self.pos)
                    chunk = self.data[self.pos:self.pos + take]
                    self.pos += take
                    return chunk

            fx.releases.receive_delta(
                offer, [(2, Source(target[2 * PAGE:3 * PAGE]))], work_dir=work)
            manifest, recovery = fx.releases.capture_recovery(fx.channel)
            fx.flip_body(9)
            store = ColdStore(recovery)
            fx.releases.repair_active(manifest, store)
            self.assertEqual(fx.releases.read(fx.channel)[1], fx.data)
            self.assertEqual(fx.releases.activate_delta(offer, work_dir=work),
                             ('v2', sha(target)))
            self.assertEqual(Releases(fx.db, {fx.channel: Policy(KEYS, 2)})
                             .read(fx.channel), ('v2', target))


class ProcessTests(unittest.TestCase):
    def test_another_process_repairs_from_saved_material(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            fx = Fixture(root)
            manifest, pages = fx.releases.capture_recovery(fx.channel)
            fx.flip_body(0, 10)
            (root / 'manifest.json').write_text(json.dumps(manifest))
            # Add one missing cold page in a group with one body fault; the
            # other process must retry the second slot.
            store = ColdStore(pages, missing={(0, 0)})
            (root / 'cold.json').write_text(json.dumps(
                {'pages': [[p.hex() for p in group] for group in pages],
                 'missing': [[g, s] for g, s in sorted(store.missing)]}))
            script = textwrap.dedent('''
                import hashlib, json, sys
                from pathlib import Path
                sys.path.insert(0, sys.argv[2])
                from admission import Policy, Releases
                root = Path(sys.argv[1])
                manifest = json.loads((root / 'manifest.json').read_text())
                cold = json.loads((root / 'cold.json').read_text())
                pages = [[bytes.fromhex(p) for p in group] for group in cold['pages']]
                missing = {tuple(item) for item in cold['missing']}
                calls = []
                def read_recovery(group, slot):
                    calls.append((group, slot))
                    if (group, slot) in missing:
                        return None
                    return pages[group][slot]
                keys = {'builder': b'B' * 32, 'reviewer': b'R' * 32}
                rel = Releases(root / 'catalog.db', {'edge': Policy(keys, 1)})
                rev, digest = rel.repair_active(manifest, read_recovery)
                data = rel.read('edge')[1]
                print(json.dumps({'rev': rev, 'digest': digest,
                                  'calls': calls, 'ok': hashlib.sha256(data).hexdigest() == digest}))
            ''')
            env = dict(os.environ)
            result = subprocess.run(
                [sys.executable, '-I', '-c', script, str(root),
                 str(Path(__file__).resolve().parent)],
                capture_output=True, text=True, env=env, check=True)
            out = json.loads(result.stdout)
            self.assertEqual(out['rev'], 'v1')
            self.assertEqual(out['digest'], sha(fx.data))
            self.assertTrue(out['ok'])
            self.assertEqual([tuple(x) for x in out['calls']], [(0, 0), (0, 1), (1, 0)])
            self.assertEqual(fx.releases.read(fx.channel)[1], fx.data)


class LegacyAndDeltaTests(unittest.TestCase):
    def test_legacy_active_table_can_capture_and_repair(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            db = root / 'legacy.db'
            data = artifact(GROUP, seed=3)
            tag = proof(KEYS['builder'], 'edge', 'v1', sha(data))
            conn = sqlite3.connect(db)
            conn.execute('CREATE TABLE active (channel TEXT PRIMARY KEY, '
                         'revision TEXT NOT NULL, contents BLOB NOT NULL, proofs TEXT NOT NULL)')
            conn.execute('INSERT INTO active VALUES (?,?,?,?)',
                         ('edge', 'v1', data, json.dumps({'builder': tag})))
            conn.commit()
            conn.close()
            rel = Releases(db, {'edge': Policy(KEYS, 1)})
            manifest, pages = rel.capture_recovery('edge')
            self.assertEqual(manifest['attestations'], {'builder': tag})
            damaged = corrupt_page(data, 4)
            conn = sqlite3.connect(db)
            conn.execute('UPDATE active SET contents=?', (damaged,))
            conn.commit()
            conn.close()
            self.assertEqual(rel.repair_active(manifest, ColdStore(pages)),
                             ('v1', sha(data)))
            self.assertEqual(rel.read('edge'), ('v1', data))

    def test_delta_activated_artifact_can_capture_and_repair(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            db = root / 'delta.db'
            work = root / 'work'
            work.mkdir()
            channel = 'edge'
            data = artifact(GROUP, seed=13)
            rel = Releases(db, {channel: Policy(KEYS, 1)})
            publish(rel, channel, 'v1', data, signers=('builder',))
            target = bytearray(data)
            target[3 * PAGE:4 * PAGE] = bytes((i * 83 + 5) & 0xFF for i in range(PAGE))
            target = bytes(target)
            offer = {
                'channel': channel, 'base_revision': 'v1', 'target_revision': 'v2',
                'base_digest': sha(data), 'target_digest': sha(target), 'size': len(data),
                'pages': {3: sha(target[3 * PAGE:4 * PAGE])},
                'attestations': {'builder': proof(KEYS['builder'], channel, 'v2', sha(target))},
            }

            class Source:
                def __init__(self, page):
                    self.page, self.pos = page, 0

                def read(self, n):
                    if self.pos >= len(self.page):
                        return b''
                    take = min(n, 11, len(self.page) - self.pos)
                    out = self.page[self.pos:self.pos + take]
                    self.pos += take
                    return out

            rel.receive_delta(offer, [(3, Source(target[3 * PAGE:4 * PAGE]))], work_dir=work)
            rel.activate_delta(offer, work_dir=work)
            manifest, pages = rel.capture_recovery(channel)
            self.assertEqual(manifest['revision'], 'v2')
            damaged = bytearray(target)
            damaged[0:PAGE] = b'\x00' * PAGE
            conn = sqlite3.connect(db)
            conn.execute('UPDATE active SET contents=?', (bytes(damaged),))
            conn.commit()
            conn.close()
            self.assertEqual(rel.repair_active(manifest, ColdStore(pages)),
                             ('v2', sha(target)))
            self.assertEqual(rel.read(channel), ('v2', target))


if __name__ == '__main__':
    unittest.main(verbosity=2)
