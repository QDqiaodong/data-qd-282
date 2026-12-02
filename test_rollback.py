"""Tests for quota rollback retention points (retain/drop/restore)."""

import hashlib
import json
import os
import sqlite3
import subprocess
import sys
import textwrap
import unittest
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory

from admission import (
    MAX_BYTES,
    MAX_POINTS,
    PAGE_SIZE,
    Policy,
    Releases,
    RollbackDenied,
    proof,
)

PAGE = PAGE_SIZE
KEYS = {
    'builder': b'B' * 32,
    'reviewer': b'R' * 32,
    'backup': b'Z' * 32,
}
PROJECT = Path(__file__).resolve().parent


def sha(data):
    return hashlib.sha256(data).hexdigest()


def artifact(size, seed):
    """Distinct bytes in every page so any corruption is detectable."""
    pages = []
    for page_no in range(size // PAGE):
        pages.append(bytes(((page_no * 131 + offset * 17 + seed) & 0xFF)
                           for offset in range(PAGE)))
    out = b''.join(pages)
    if len(out) < size:  # size is always page-aligned in this module
        out += bytes((i * seed + 5) & 0xFF for i in range(size - len(out)))
    return out


def publish(releases, channel, revision, data, signers=('builder',), path=None,
            keys=None):
    if keys is None:
        keyring = KEYS
    elif isinstance(keys, dict) and channel in keys and isinstance(
            keys[channel], dict):
        keyring = keys[channel]
    else:
        keyring = keys
    target = Path(path or (Path(releases.database).parent / f'{channel}-{revision}.bin'))
    target.write_bytes(data)
    releases.publish(
        channel, revision, target,
        {name: proof(keyring[name], channel, revision, sha(data)) for name in signers})
    return target


def active_identity(releases, channel):
    with closing(releases._connect()) as db:
        row = Releases._current_identity(db, channel)
    if row is None:
        return None
    revision, data, _proofs = row
    return revision, sha(data)


def active_proofs(releases, channel):
    with closing(releases._connect()) as db:
        row = db.execute(
            'SELECT proofs FROM active_meta WHERE channel=?', (channel,)).fetchone()
    return json.loads(row[0])


class MemoryMedia:
    """Reopenable in-memory paged media with write/read instrumentation."""

    def __init__(self, slots, *, write_fail_after=None, read_faults=()):
        self.slots = slots
        self.pages = {}
        self.write_log = []
        self.read_log = []
        self.write_calls = 0
        self._write_fail_after = write_fail_after
        self._read_faults = set(read_faults)

    def write(self, slot, data):
        if not isinstance(data, (bytes, bytearray)) or len(data) != PAGE:
            raise OSError('media writes require exactly one 4096-byte page')
        if not 0 <= slot < self.slots:
            raise OSError('slot out of range')
        self.write_calls += 1
        # Durable whole-slot effect before the call returns.
        self.pages[slot] = bytes(data)
        self.write_log.append(slot)
        if self._write_fail_after is not None and self.write_calls >= self._write_fail_after:
            raise OSError('injected media failure')

    def read(self, slot):
        self.read_log.append(slot)
        if slot in self._read_faults:
            raise OSError('injected read failure')
        if not 0 <= slot < self.slots:
            raise OSError('slot out of range')
        return self.pages.get(slot, b'\x00' * PAGE)


class FileMedia:
    """File-backed paged media; a new instance on the same dir reopens it."""

    def __init__(self, root, slots):
        self.root = Path(root)
        self.slots = slots
        self.root.mkdir(parents=True, exist_ok=True)

    def _path(self, slot):
        return self.root / f'{slot:04d}.page'

    def write(self, slot, data):
        if len(data) != PAGE:
            raise OSError('media writes require exactly one 4096-byte page')
        final = self._path(slot)
        tmp = self.root / f'.{slot}.tmp'
        with open(tmp, 'wb') as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, final)
        dir_fd = os.open(self.root, os.O_RDONLY)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)

    def read(self, slot):
        return self._path(slot).read_bytes()


class RollbackTestBase(unittest.TestCase):
    def make_releases(self, root, channels=('east', 'west'), threshold=1,
                      signers=('builder',)):
        db = Path(root) / 'catalog.db'
        policies = {
            channel: Policy({name: KEYS[name] for name in signers}, threshold)
            for channel in channels}
        return Releases(db, policies), db

    def seed(self, releases, channels, seed, *, size=PAGE, revision='v1',
             signers=('builder',), keys=None):
        bodies = {}
        for index, channel in enumerate(channels):
            data = artifact(size, seed + index * 100)
            publish(releases, channel, revision, data, signers=signers,
                    keys=keys)
            bodies[channel] = data
        return bodies


class RetainBasicTests(RollbackTestBase):
    def test_retain_returns_sorted_receipt_and_pins_the_view(self):
        with TemporaryDirectory() as tmp:
            rel, _db = self.make_releases(Path(tmp))
            bodies = self.seed(rel, ('east', 'west'), seed=3)
            media = MemoryMedia(16)
            receipt = rel.retain_point('p1', ['west', 'east'], media)
            self.assertEqual(
                receipt,
                (('east', 'v1', sha(bodies['east']), PAGE),
                 ('west', 'v1', sha(bodies['west']), PAGE)))
            self.assertTrue(all(isinstance(item, tuple) and len(item) == 4
                                for item in receipt))
            # Two body pages, two distinct slots, each written exactly once.
            self.assertEqual(sorted(media.write_log), [0, 1])
            self.assertEqual(media.write_calls, 2)
            # Later active changes must not alter the retained point.
            publish(rel, 'east', 'v2', artifact(PAGE, seed=99))
            rel2 = Releases(rel.database, dict(rel._policies))
            again = rel2.retain_point  # method exists on reopened instances
            media2 = MemoryMedia(16)
            media2.pages = dict(media.pages)  # another object on the same media
            receipt2 = rel2.restore_point(
                'p1', {'east': active_identity(rel2, 'east'),
                       'west': active_identity(rel2, 'west')}, media2)
            self.assertEqual(receipt2, receipt)
            self.assertEqual(rel2.read('east'), ('v1', bodies['east']))
            self.assertEqual(rel2.read('west'), ('v1', bodies['west']))

    def test_retained_body_lives_only_on_media_not_sqlite(self):
        with TemporaryDirectory() as tmp:
            rel, db = self.make_releases(Path(tmp))
            self.seed(rel, ('east',), seed=5)
            media = MemoryMedia(8)
            rel.retain_point('p1', ['east'], media)
            # No retained 4 KiB body page may be stored in any SQLite table.
            for table in ('retain_points', 'retain_channels', 'retain_pages'):
                rows = sqlite3.connect(db).execute(
                    f'SELECT * FROM {table}').fetchall()
                for row in rows:
                    for value in row:
                        self.assertFalse(
                            isinstance(value, bytes) and len(value) == PAGE)
            slots = {r[0] for r in sqlite3.connect(db).execute(
                'SELECT slot FROM retain_pages')}
            self.assertEqual(slots, {0})
            self.assertEqual(media.pages[0], artifact(PAGE, 5))

    def test_retain_requires_policy_and_active_record(self):
        with TemporaryDirectory() as tmp:
            rel, _db = self.make_releases(Path(tmp), channels=('east',))
            media = MemoryMedia(8)
            with self.assertRaises(RollbackDenied) as cm:
                rel.retain_point('p1', ['west'], media)
            self.assertEqual(cm.exception.reason, 'missing_channel')
            with self.assertRaises(RollbackDenied) as cm:
                rel.retain_point('p1', ['east'], media)
            self.assertEqual(cm.exception.reason, 'missing_channel')
            self.assertEqual(media.write_calls, 0)

    def test_policy_rejected_at_retain_changes_nothing(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            rel, _db = self.make_releases(root)
            self.seed(rel, ('east', 'west'), seed=7)
            strict = Releases(rel.database, {
                'east': Policy({'builder': KEYS['builder']}, 1),
                'west': Policy({'reviewer': KEYS['reviewer']}, 1),
            })
            media = MemoryMedia(8)
            before = active_identity(rel, 'east'), active_identity(rel, 'west')
            with self.assertRaises(RollbackDenied) as cm:
                strict.retain_point('p1', ['east', 'west'], media)
            self.assertEqual(cm.exception.reason, 'policy_rejected')
            self.assertEqual(media.write_calls, 0)
            self.assertEqual(
                (active_identity(rel, 'east'), active_identity(rel, 'west')),
                before)
            self.assertFalse(strict.drop_point('p1'))

    def test_duplicate_point_name_is_refused_never_overwritten(self):
        with TemporaryDirectory() as tmp:
            rel, _db = self.make_releases(Path(tmp))
            self.seed(rel, ('east',), seed=1)
            media = MemoryMedia(8)
            rel.retain_point('p1', ['east'], media)
            publish(rel, 'east', 'v2', artifact(PAGE, seed=2))
            with self.assertRaises(RollbackDenied) as cm:
                rel.retain_point('p1', ['east'], media)
            self.assertEqual(cm.exception.reason, 'point_exists')
            # The original point still restores the original v1 bytes.
            rel.restore_point(
                'p1', {'east': active_identity(rel, 'east')}, media)
            self.assertEqual(rel.read('east'), ('v1', artifact(PAGE, 1)))

    def test_multi_page_artifact_uses_one_slot_per_page(self):
        with TemporaryDirectory() as tmp:
            rel, _db = self.make_releases(Path(tmp))
            data = artifact(4 * PAGE, seed=13)
            publish(rel, 'east', 'v1', data)
            media = MemoryMedia(16)
            receipt = rel.retain_point('p1', ['east'], media)
            self.assertEqual(receipt, (('east', 'v1', sha(data), 4 * PAGE),))
            self.assertEqual(sorted(media.write_log), [0, 1, 2, 3])


class CapacityTests(RollbackTestBase):
    def test_fragmented_free_slots_still_admit_a_fitting_point(self):
        with TemporaryDirectory() as tmp:
            rel, _db = self.make_releases(Path(tmp))
            self.seed(rel, ('east', 'west'), seed=3)
            media = MemoryMedia(8)
            for name in ('a', 'b', 'c', 'd'):
                rel.retain_point(name, ['east', 'west'], media)
            self.assertEqual(sorted(media.write_log), list(range(8)))
            # Free slots {0,1,4,5}: two separated runs, four slots overall.
            self.assertTrue(rel.drop_point('a'))
            self.assertTrue(rel.drop_point('c'))
            used = {r[0] for r in sqlite3.connect(rel.database).execute(
                'SELECT slot FROM retain_pages')}
            self.assertEqual(used, {2, 3, 6, 7})
            # A four-page point must fit despite the fragmentation.
            publish(rel, 'east', 'v9', artifact(2 * PAGE, seed=21))
            publish(rel, 'west', 'v9', artifact(2 * PAGE, seed=22))
            receipt = rel.retain_point('big', ['east', 'west'], media)
            self.assertEqual(sum(item[3] for item in receipt), 4 * PAGE)
            self.assertEqual(
                {r[0] for r in sqlite3.connect(rel.database).execute(
                    'SELECT slot FROM retain_pages')}, set(range(8)))

    def test_insufficient_free_slots_reports_no_capacity_and_keeps_points(self):
        with TemporaryDirectory() as tmp:
            rel, _db = self.make_releases(Path(tmp))
            self.seed(rel, ('east', 'west'), seed=3)
            media = MemoryMedia(8)
            rel.retain_point('a', ['east', 'west'], media)
            rel.retain_point('b', ['east', 'west'], media)
            rel.retain_point('c', ['east', 'west'], media)
            rel.retain_point('d', ['east', 'west'], media)
            self.assertEqual(media.write_calls, 8)  # media fully occupied
            with self.assertRaises(RollbackDenied) as cm:
                rel.retain_point('e', ['east'], media)
            self.assertEqual(cm.exception.reason, 'no_capacity')
            self.assertEqual(media.write_calls, 8)  # nothing written for e
            existing = {r[0] for r in sqlite3.connect(rel.database).execute(
                'SELECT DISTINCT point FROM retain_points')}
            self.assertEqual(existing, {'a', 'b', 'c', 'd'})

    def test_point_limit_is_128(self):
        with TemporaryDirectory() as tmp:
            rel, _db = self.make_releases(Path(tmp))
            self.seed(rel, ('east',), seed=3)
            media = MemoryMedia(4096)
            for index in range(MAX_POINTS):
                rel.retain_point(f'point-{index:03d}', ['east'], media)
            with self.assertRaises(RollbackDenied) as cm:
                rel.retain_point('one-too-many', ['east'], media)
            self.assertEqual(cm.exception.reason, 'no_capacity')
            self.assertEqual(media.write_calls, MAX_POINTS)

    def test_failed_write_consumes_no_capacity_and_slots_are_reused(self):
        with TemporaryDirectory() as tmp:
            rel, _db = self.make_releases(Path(tmp))
            publish(rel, 'east', 'v1', artifact(2 * PAGE, seed=4))
            media = MemoryMedia(8, write_fail_after=1)
            with self.assertRaises(OSError):
                rel.retain_point('p1', ['east'], media)
            # The point is invisible and no slot is recorded as occupied.
            self.assertFalse(rel.drop_point('p1'))
            used = {r[0] for r in sqlite3.connect(rel.database).execute(
                'SELECT slot FROM retain_pages')}
            self.assertEqual(used, set())
            retry = MemoryMedia(8)
            retry.pages = dict(media.pages)  # another object on the same media
            receipt = rel.retain_point('p1', ['east'], retry)
            self.assertEqual(receipt[0][2], sha(artifact(2 * PAGE, 4)))
            # Orphaned lowest slots were reclaimed rather than skipped.
            self.assertEqual(sorted(retry.write_log), [0, 1])


class DropTests(RollbackTestBase):
    def test_drop_frees_capacity_without_media_or_active_access(self):
        with TemporaryDirectory() as tmp:
            rel, _db = self.make_releases(Path(tmp))
            bodies = self.seed(rel, ('east', 'west'), seed=6)
            media = MemoryMedia(8)
            rel.retain_point('p1', ['east', 'west'], media)

            class UnreachableMedia:
                slots = 8

                def read(self, slot):
                    raise AssertionError('drop must not read media')

                def write(self, slot, data):
                    raise AssertionError('drop must not write media')

            # Media may be omitted and is never touched either way.
            self.assertTrue(rel.drop_point('p1', UnreachableMedia()))
            self.assertFalse(rel.drop_point('p1'))
            self.assertEqual(sqlite3.connect(rel.database).execute(
                'SELECT COUNT(*) FROM retain_pages').fetchone()[0], 0)
            # Active catalog is untouched.
            self.assertEqual(rel.read('east'), ('v1', bodies['east']))
            # Freed slots accept a new point immediately.
            rel.retain_point('p2', ['east', 'west'], media)
            self.assertEqual(media.write_log, [0, 1, 0, 1])


class RestoreTests(RollbackTestBase):
    def test_restore_swaps_revision_body_and_endorsements_together(self):
        with TemporaryDirectory() as tmp:
            rel, _db = self.make_releases(Path(tmp), signers=('builder', 'reviewer'))
            old = self.seed(rel, ('east', 'west'), seed=8,
                            signers=('builder', 'reviewer'))
            media = MemoryMedia(16)
            receipt = rel.retain_point('p1', ['east', 'west'], media)
            old_proofs = {ch: active_proofs(rel, ch) for ch in ('east', 'west')}

            new = {}
            for index, channel in enumerate(('east', 'west')):
                body = artifact(PAGE, seed=70 + index)
                publish(rel, channel, 'v2', body, signers=('builder',))
                new[channel] = body
            expected = {ch: active_identity(rel, ch) for ch in ('east', 'west')}
            restored = rel.restore_point('p1', expected, media)
            self.assertEqual(restored, receipt)
            for channel in ('east', 'west'):
                self.assertEqual(rel.read(channel), ('v1', old[channel]))
                self.assertEqual(active_proofs(rel, channel), old_proofs[channel])
            # The point is not consumed.
            publish(rel, 'east', 'v3', new['east'])
            publish(rel, 'west', 'v3', new['west'])
            expected = {ch: active_identity(rel, ch) for ch in ('east', 'west')}
            self.assertEqual(rel.restore_point('p1', expected, media), receipt)
            self.assertEqual(rel.read('west'), ('v1', old['west']))

    def test_same_revision_name_different_body_is_restorable(self):
        with TemporaryDirectory() as tmp:
            rel, _db = self.make_releases(Path(tmp))
            body_a = artifact(PAGE, seed=31)
            publish(rel, 'east', 'rev-x', body_a)
            media = MemoryMedia(8)
            rel.retain_point('p1', ['east'], media)
            body_b = artifact(PAGE, seed=32)
            publish(rel, 'east', 'rev-x', body_b)  # same revision name
            self.assertEqual(
                active_identity(rel, 'east'), ('rev-x', sha(body_b)))
            rel.restore_point(
                'p1', {'east': ('rev-x', sha(body_b))}, media)
            self.assertEqual(rel.read('east'), ('rev-x', body_a))

    def test_missing_point_members_mismatch_and_stale_active(self):
        with TemporaryDirectory() as tmp:
            rel, _db = self.make_releases(Path(tmp))
            self.seed(rel, ('east', 'west'), seed=9)
            media = MemoryMedia(16)
            rel.retain_point('p1', ['east', 'west'], media)

            class StrictMedia(MemoryMedia):
                def read(self, slot):
                    raise AssertionError('no media read allowed on this path')

            strict_media = StrictMedia(16)
            with self.assertRaises(RollbackDenied) as cm:
                rel.restore_point(
                    'nope', {ch: active_identity(rel, ch)
                             for ch in ('east', 'west')}, strict_media)
            self.assertEqual(cm.exception.reason, 'missing_point')
            self.assertEqual(strict_media.read_log, [])

            with self.assertRaises(RollbackDenied) as cm:
                rel.restore_point(
                    'p1', {'east': active_identity(rel, 'east')}, strict_media)
            self.assertEqual(cm.exception.reason, 'members_mismatch')
            self.assertEqual(strict_media.read_log, [])

            # A stale expectation (wrong digest, then wrong revision) is
            # rejected before any media access and changes nothing.
            current = {ch: active_identity(rel, ch) for ch in ('east', 'west')}
            stale = dict(current)
            stale['east'] = (current['east'][0], '0' * 64)
            with self.assertRaises(RollbackDenied) as cm:
                rel.restore_point('p1', stale, strict_media)
            self.assertEqual(cm.exception.reason, 'stale_active')
            self.assertEqual(strict_media.read_log, [])
            stale = dict(current)
            stale['west'] = ('ancient', current['west'][1])
            with self.assertRaises(RollbackDenied) as cm:
                rel.restore_point('p1', stale, strict_media)
            self.assertEqual(cm.exception.reason, 'stale_active')
            self.assertEqual(strict_media.read_log, [])
            self.assertEqual(
                {ch: active_identity(rel, ch) for ch in ('east', 'west')},
                current)

    def test_missing_restore_policy_is_missing_channel(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            rel, _db = self.make_releases(root)
            self.seed(rel, ('east', 'west'), seed=2)
            media = MemoryMedia(16)
            rel.retain_point('p1', ['east', 'west'], media)
            limited = Releases(rel.database,
                               {'east': Policy({'builder': KEYS['builder']}, 1)})
            with self.assertRaises(RollbackDenied) as cm:
                limited.restore_point(
                    'p1',
                    {'east': active_identity(rel, 'east'),
                     'west': active_identity(rel, 'west')}, media)
            self.assertEqual(cm.exception.reason, 'missing_channel')

    def test_archive_mismatch_on_corrupt_or_undersized_page(self):
        with TemporaryDirectory() as tmp:
            rel, _db = self.make_releases(Path(tmp))
            self.seed(rel, ('east',), seed=4)
            media = MemoryMedia(8)
            rel.retain_point('p1', ['east'], media)

            class CorruptMedia(MemoryMedia):
                def read(self, slot):
                    page = super().read(slot)
                    return b'\xff' + page[1:]

            corrupt = CorruptMedia(8)
            corrupt.pages = dict(media.pages)
            with self.assertRaises(RollbackDenied) as cm:
                rel.restore_point(
                    'p1', {'east': active_identity(rel, 'east')}, corrupt)
            self.assertEqual(cm.exception.reason, 'archive_mismatch')

            class ShortMedia(MemoryMedia):
                def read(self, slot):
                    return super().read(slot)[:-1]

            short = ShortMedia(8)
            short.pages = dict(media.pages)
            with self.assertRaises(RollbackDenied) as cm:
                rel.restore_point(
                    'p1', {'east': active_identity(rel, 'east')}, short)
            self.assertEqual(cm.exception.reason, 'archive_mismatch')
            # Active catalog unchanged after either refusal.
            self.assertEqual(rel.read('east'), ('v1', artifact(PAGE, 4)))

    def test_media_errors_propagate_unwrapped(self):
        with TemporaryDirectory() as tmp:
            rel, _db = self.make_releases(Path(tmp))
            self.seed(rel, ('east',), seed=4)
            media = MemoryMedia(8)
            rel.retain_point('p1', ['east'], media)
            faulty = MemoryMedia(8, read_faults=(0,))
            faulty.pages = dict(media.pages)
            with self.assertRaises(OSError):
                rel.restore_point(
                    'p1', {'east': active_identity(rel, 'east')}, faulty)
            # An OSError must not change the active catalog.
            self.assertEqual(rel.read('east'), ('v1', artifact(PAGE, 4)))

    def test_restore_policy_rejection_is_all_or_nothing(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            rel, _db = self.make_releases(root)
            old = self.seed(rel, ('east', 'west'), seed=10)
            media = MemoryMedia(16)
            rel.retain_point('p1', ['east', 'west'], media)
            publish(rel, 'east', 'v2', artifact(PAGE, seed=11))
            publish(rel, 'west', 'v2', artifact(PAGE, seed=12))
            before = {ch: active_identity(rel, ch) for ch in ('east', 'west')}

            strict = Releases(rel.database, {
                'east': Policy({'builder': KEYS['builder']}, 1),
                'west': Policy({'reviewer': KEYS['reviewer']}, 1),
            })
            with self.assertRaises(RollbackDenied) as cm:
                strict.restore_point('p1', before, media)
            self.assertEqual(cm.exception.reason, 'policy_rejected')
            self.assertEqual(
                {ch: active_identity(rel, ch) for ch in ('east', 'west')},
                before)
            self.assertEqual(rel.read('east'), ('v2', artifact(PAGE, 11)))
            self.assertEqual(rel.read('west'), ('v2', artifact(PAGE, 12)))

    def test_independent_publish_during_media_read_wins(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            rel, _db = self.make_releases(root)
            old = self.seed(rel, ('east', 'west'), seed=14)
            media = MemoryMedia(16)
            rel.retain_point('p1', ['east', 'west'], media)
            independent = artifact(PAGE, seed=88)
            expected = {ch: active_identity(rel, ch) for ch in ('east', 'west')}

            class RacingMedia(MemoryMedia):
                def read(self, slot):
                    page = super().read(slot)
                    if not self.read_log[:-1]:  # first media read only
                        publish(rel, 'west', 'v1', independent)
                    return page

            racing = RacingMedia(16)
            racing.pages = dict(media.pages)
            with self.assertRaises(RollbackDenied) as cm:
                rel.restore_point('p1', expected, racing)
            self.assertEqual(cm.exception.reason, 'stale_active')
            # east stayed at its pre-rollback identity; west keeps the
            # independently published bytes.
            self.assertEqual(active_identity(rel, 'east'), expected['east'])
            self.assertEqual(rel.read('west'), ('v1', independent))

    def test_concurrent_publish_during_retain_does_not_corrupt_point(self):
        with TemporaryDirectory() as tmp:
            rel, _db = self.make_releases(Path(tmp))
            old = self.seed(rel, ('east',), seed=15)
            newer = artifact(PAGE, seed=16)

            class RacingMedia(MemoryMedia):
                def write(self, slot, data):
                    super().write(slot, data)
                    publish(rel, 'east', 'v2', newer)

            media = RacingMedia(8)
            receipt = rel.retain_point('p1', ['east'], media)
            self.assertEqual(receipt, (('east', 'v1', sha(old['east']), PAGE),))
            # The point still restores the pinned v1 bytes from current v2.
            rel.restore_point(
                'p1', {'east': active_identity(rel, 'east')}, media)
            self.assertEqual(rel.read('east'), ('v1', old['east']))


class ArgumentValidationTests(RollbackTestBase):
    def test_point_and_channel_name_ranges(self):
        with TemporaryDirectory() as tmp:
            rel, _db = self.make_releases(Path(tmp))
            self.seed(rel, ('east',), seed=1)
            media = MemoryMedia(8)
            for bad_point in ('', 'x' * 129, 123, None):
                with self.assertRaises(ValueError):
                    rel.retain_point(bad_point, ['east'], media)
                with self.assertRaises(ValueError):
                    rel.drop_point(bad_point)
            long_name = '通' * 43  # 129 UTF-8 bytes
            with self.assertRaises(ValueError):
                rel.retain_point(long_name, ['east'], media)
            for bad_channels in ([], tuple(range(17)),
                                 ['east', 'east'], 'east', b'east', [1],
                                 [None], ['']):
                with self.assertRaises(ValueError):
                    rel.retain_point('p1', bad_channels, media)

    def test_sixteen_channels_are_allowed_seventeen_are_not(self):
        with TemporaryDirectory() as tmp:
            rel, _db = self.make_releases(
                Path(tmp), channels=[f'ch{i:02d}' for i in range(17)])
            for i in range(17):
                publish(rel, f'ch{i:02d}', 'v1', artifact(PAGE, seed=i))
            media = MemoryMedia(4096)
            names = [f'ch{i:02d}' for i in range(16)]
            receipt = rel.retain_point('ok', names, media)
            self.assertEqual(len(receipt), 16)
            with self.assertRaises(ValueError):
                rel.retain_point('bad', [f'ch{i:02d}' for i in range(17)], media)

    def test_media_shape(self):
        with TemporaryDirectory() as tmp:
            rel, _db = self.make_releases(Path(tmp))
            self.seed(rel, ('east',), seed=1)
            for bad in (7, 4097, '8', None):
                media = MemoryMedia(8)
                media.slots = bad
                with self.assertRaises(ValueError):
                    rel.retain_point('p1', ['east'], media)
                with self.assertRaises(ValueError):
                    rel.restore_point(
                        'p1', {'east': active_identity(rel, 'east')}, media)

            class NoRead:
                slots = 8
                write = MemoryMedia.write

            class NoWrite:
                slots = 8
                read = MemoryMedia.read

            with self.assertRaises(ValueError):
                rel.retain_point('p1', ['east'], NoRead())
            with self.assertRaises(ValueError):
                rel.retain_point('p1', ['east'], NoWrite())

    def test_expected_shape(self):
        with TemporaryDirectory() as tmp:
            rel, _db = self.make_releases(Path(tmp))
            self.seed(rel, ('east', 'west'), seed=1)
            media = MemoryMedia(8)
            rel.retain_point('p1', ['east', 'west'], media)
            good = {ch: active_identity(rel, ch) for ch in ('east', 'west')}
            for bad in (
                [('east', good['east'])],
                {'east': ('v1',)},
                {'east': ('v1', 'Z' * 64)},
                {'east': ('v1', '0' * 63)},
                {'east': (1, '0' * 64)},
                {'east': ('', '0' * 64)},
                {},
                {f'c{i}': ('v1', '0' * 64) for i in range(17)},
            ):
                with self.assertRaises(ValueError):
                    rel.restore_point('p1', bad, media)

    def test_retained_records_must_fit_new_contract(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            rel, db = self.make_releases(root)
            publish(rel, 'east', 'v1', artifact(PAGE, seed=1))
            media = MemoryMedia(8)

            # An active artifact whose length is not a positive multiple of
            # 4096 cannot be captured by the new interface.
            conn = sqlite3.connect(db)
            conn.execute('UPDATE active SET contents=? WHERE channel=?',
                         (b'short', 'east'))
            conn.commit()
            conn.close()
            with self.assertRaises(ValueError):
                rel.retain_point('p1', ['east'], media)

            # Empty artifacts are likewise outside the retention range.
            conn = sqlite3.connect(db)
            conn.execute('UPDATE active SET contents=? WHERE channel=?',
                         (b'', 'east'))
            conn.commit()
            conn.close()
            with self.assertRaises(ValueError):
                rel.retain_point('p2', ['east'], media)

            # 33 endorsements exceed the 32-item cap.
            publish(rel, 'east', 'v1', artifact(PAGE, seed=1))
            too_many = {f'signer{i:02d}': '0' * 64 for i in range(33)}
            conn = sqlite3.connect(db)
            conn.execute('UPDATE active SET proofs=? WHERE channel=?',
                         (json.dumps(too_many), 'east'))
            conn.execute('UPDATE active_meta SET proofs=? WHERE channel=?',
                         (json.dumps(too_many), 'east'))
            conn.commit()
            conn.close()
            with self.assertRaises(ValueError):
                rel.retain_point('p3', ['east'], media)

    def test_max_bytes_boundary(self):
        with TemporaryDirectory() as tmp:
            rel, _db = self.make_releases(Path(tmp))
            data = artifact(MAX_BYTES, seed=19)
            publish(rel, 'east', 'v1', data)
            media = MemoryMedia(4096)
            receipt = rel.retain_point('p1', ['east'], media)
            self.assertEqual(receipt[0][3], MAX_BYTES)
            self.assertEqual(len(media.write_log), MAX_BYTES // PAGE)


class CompatTests(RollbackTestBase):
    def test_legacy_active_table_supports_retain_and_restore(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            db = root / 'legacy.db'
            data = artifact(PAGE, seed=23)
            tag = proof(KEYS['builder'], 'east', 'v1', sha(data))
            conn = sqlite3.connect(db)
            conn.execute('CREATE TABLE active (channel TEXT PRIMARY KEY, '
                         'revision TEXT NOT NULL, contents BLOB NOT NULL, '
                         'proofs TEXT NOT NULL)')
            conn.execute('INSERT INTO active VALUES (?,?,?,?)',
                         ('east', 'v1', data, json.dumps({'builder': tag})))
            conn.commit()
            conn.close()
            rel = Releases(db, {'east': Policy({'builder': KEYS['builder']}, 1)})
            media = MemoryMedia(8)
            receipt = rel.retain_point('p1', ['east'], media)
            self.assertEqual(receipt, (('east', 'v1', sha(data), PAGE),))
            publish(rel, 'east', 'v2', artifact(PAGE, seed=24))
            rel.restore_point(
                'p1', {'east': active_identity(rel, 'east')}, media)
            self.assertEqual(rel.read('east'), ('v1', data))

    def test_delta_activated_record_supports_retain_and_restore(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            rel, db = self.make_releases(root)
            work = root / 'work'
            work.mkdir()
            base = artifact(PAGE, seed=25)
            publish(rel, 'east', 'v1', base)
            target = bytes((b ^ 0x5A) for b in base)

            class Source:
                def __init__(self, data):
                    self.data, self.pos = data, 0

                def read(self, n):
                    chunk = self.data[self.pos:self.pos + n]
                    self.pos += len(chunk)
                    return chunk

            offer = {
                'channel': 'east', 'base_revision': 'v1',
                'target_revision': 'v2',
                'base_digest': sha(base), 'target_digest': sha(target),
                'size': PAGE, 'pages': {0: sha(target)},
                'attestations': {'builder': proof(
                    KEYS['builder'], 'east', 'v2', sha(target))},
            }
            rel.receive_delta(offer, [(0, Source(target))], work_dir=work)
            rel.activate_delta(offer, work_dir=work)
            media = MemoryMedia(8)
            receipt = rel.retain_point('p1', ['east'], media)
            self.assertEqual(receipt, (('east', 'v2', sha(target), PAGE),))
            publish(rel, 'east', 'v3', artifact(PAGE, seed=26))
            rel.restore_point(
                'p1', {'east': active_identity(rel, 'east')}, media)
            self.assertEqual(rel.read('east'), ('v2', target))
            self.assertEqual(active_proofs(rel, 'east'),
                             offer['attestations'])

    def test_restore_keeps_other_channels_and_delta_progress(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            rel, db = self.make_releases(root, channels=('east', 'west', 'edge'))
            rel._policies['edge'] = Policy({'builder': KEYS['builder']}, 1)
            self.seed(rel, ('east', 'west'), seed=27)
            edge_base = artifact(PAGE, seed=28)
            publish(rel, 'edge', 'v1', edge_base)
            work = root / 'work'
            work.mkdir()
            edge_target = bytes((b ^ 0x3C) for b in edge_base)
            offer = {
                'channel': 'edge', 'base_revision': 'v1',
                'target_revision': 'v2',
                'base_digest': sha(edge_base), 'target_digest': sha(edge_target),
                'size': PAGE, 'pages': {0: sha(edge_target)},
                'attestations': {'builder': proof(
                    KEYS['builder'], 'edge', 'v2', sha(edge_target))},
            }

            class Source:
                def __init__(self, data):
                    self.data, self.pos = data, 0

                def read(self, n):
                    chunk = self.data[self.pos:self.pos + n]
                    self.pos += len(chunk)
                    return chunk

            rel.receive_delta(offer, [(0, Source(edge_target))], work_dir=work)
            media = MemoryMedia(16)
            rel.retain_point('p1', ['east', 'west'], media)
            publish(rel, 'east', 'v2', artifact(PAGE, seed=29))
            publish(rel, 'west', 'v2', artifact(PAGE, seed=30))
            rel.restore_point(
                'p1',
                {ch: active_identity(rel, ch) for ch in ('east', 'west')},
                media)
            self.assertEqual(rel.read('east'), ('v1', artifact(PAGE, 27)))
            self.assertEqual(rel.read('west'), ('v1', artifact(PAGE, 127)))
            # Unrelated channel and its pending delta progress are intact.
            self.assertEqual(rel.read('edge'), ('v1', edge_base))
            self.assertEqual(rel.activate_delta(offer, work_dir=work),
                             ('v2', sha(edge_target)))


class CollectSink:
    def __init__(self):
        self.parts = {}
        self.receipt = None
        self.aborted = False

    def write(self, channel, offset, data):
        part = self.parts.setdefault(channel, bytearray())
        part[offset:offset + len(data)] = data

    def commit(self, receipt):
        self.receipt = receipt

    def abort(self):
        self.aborted = True


class IntegrityAndReopenTests(RollbackTestBase):
    def test_reopen_with_another_media_object_keeps_point_working(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            rel, _db = self.make_releases(root)
            bodies = self.seed(rel, ('east', 'west'), seed=33)
            first = MemoryMedia(16)
            rel.retain_point('p1', ['east', 'west'], first)
            second = MemoryMedia(16)
            second.pages = dict(first.pages)  # new object, same media contents
            reopened = Releases(rel.database, dict(rel._policies))
            publish(reopened, 'east', 'v2', artifact(PAGE, seed=34))
            reopened.restore_point(
                'p1', {ch: active_identity(reopened, ch)
                       for ch in ('east', 'west')}, second)
            self.assertEqual(reopened.read('east'), ('v1', bodies['east']))
            self.assertEqual(reopened.read('west'), ('v1', bodies['west']))

    def test_archive_mismatch_when_metadata_loses_a_page(self):
        with TemporaryDirectory() as tmp:
            rel, _db = self.make_releases(Path(tmp))
            publish(rel, 'east', 'v1', artifact(3 * PAGE, seed=35))
            media = MemoryMedia(8)
            rel.retain_point('p1', ['east'], media)
            conn = sqlite3.connect(rel.database)
            conn.execute('DELETE FROM retain_pages WHERE point=? AND page_no=1',
                         ('p1',))
            conn.commit()
            conn.close()
            with self.assertRaises(RollbackDenied) as cm:
                rel.restore_point(
                    'p1', {'east': active_identity(rel, 'east')}, media)
            self.assertEqual(cm.exception.reason, 'archive_mismatch')

    def test_full_body_digest_corruption_is_archive_mismatch(self):
        with TemporaryDirectory() as tmp:
            rel, _db = self.make_releases(Path(tmp))
            publish(rel, 'east', 'v1', artifact(2 * PAGE, seed=36))
            media = MemoryMedia(8)
            rel.retain_point('p1', ['east'], media)
            # Tamper the recorded full-body digest; page digests still match.
            conn = sqlite3.connect(rel.database)
            conn.execute('UPDATE retain_channels SET digest=? WHERE point=?',
                         ('0' * 64, 'p1'))
            conn.commit()
            conn.close()
            with self.assertRaises(RollbackDenied) as cm:
                rel.restore_point(
                    'p1', {'east': active_identity(rel, 'east')}, media)
            self.assertEqual(cm.exception.reason, 'archive_mismatch')

    def test_wrong_length_media_write_is_an_oserror_and_point_invisible(self):
        with TemporaryDirectory() as tmp:
            rel, _db = self.make_releases(Path(tmp))
            self.seed(rel, ('east',), seed=37)

            class ShortWriteMedia(MemoryMedia):
                def write(self, slot, data):
                    super().write(slot, data[:-1])
                    raise OSError('device only accepts full pages')

            media = ShortWriteMedia(8)
            with self.assertRaises(OSError):
                rel.retain_point('p1', ['east'], media)
            self.assertFalse(rel.drop_point('p1'))
            self.assertEqual(
                sqlite3.connect(rel.database).execute(
                    'SELECT COUNT(*) FROM retain_points').fetchone()[0], 0)

    def test_capacity_check_counts_only_committed_points(self):
        with TemporaryDirectory() as tmp:
            rel, _db = self.make_releases(Path(tmp))
            self.seed(rel, ('east', 'west'), seed=38)
            media = MemoryMedia(8, write_fail_after=2)
            with self.assertRaises(OSError):
                rel.retain_point('crashed', ['east', 'west'], media)
            # Two orphaned durable pages exist on media but zero are owned.
            self.assertEqual(
                sqlite3.connect(rel.database).execute(
                    'SELECT COUNT(*) FROM retain_pages').fetchone()[0], 0)
            clean = MemoryMedia(8)
            clean.pages = dict(media.pages)
            # Four full points (eight pages) still fit on reopen-equivalent.
            for name in ('a', 'b', 'c', 'd'):
                rel.retain_point(name, ['east', 'west'], clean)
            self.assertEqual(
                sqlite3.connect(rel.database).execute(
                    'SELECT COUNT(DISTINCT point) FROM retain_points'
                ).fetchone()[0], 4)

    def test_utf8_name_budget_is_counted_in_bytes(self):
        with TemporaryDirectory() as tmp:
            rel, _db = self.make_releases(Path(tmp))
            self.seed(rel, ('east',), seed=39)
            media = MemoryMedia(8)
            rel.retain_point('点' * 42, ['east'], media)  # 126 UTF-8 bytes
            with self.assertRaises(ValueError):
                rel.retain_point('点' * 43, ['east'], media)  # 129 bytes

    def test_endorsements_are_restored_with_original_registered_names(self):
        with TemporaryDirectory() as tmp:
            rel, _db = self.make_releases(
                Path(tmp), signers=('builder', 'reviewer'))
            data = artifact(PAGE, seed=41)
            publish(rel, 'east', 'v1', data,
                    signers=('builder', 'reviewer'))
            media = MemoryMedia(8)
            rel.retain_point('p1', ['east'], media)
            self.assertEqual(
                set(active_proofs(rel, 'east')), {'builder', 'reviewer'})
            publish(rel, 'east', 'v2', artifact(PAGE, seed=42),
                    signers=('builder',))
            rel.restore_point(
                'p1', {'east': active_identity(rel, 'east')}, media)
            self.assertEqual(
                set(active_proofs(rel, 'east')), {'builder', 'reviewer'})
            self.assertTrue(rel.read('east'))


class ProcessCrashTests(RollbackTestBase):
    """Acceptance scenario 1: fragmented frees, per-write crashes and retry."""

    DRIVER = textwrap.dedent('''
        import os, sys
        sys.path.insert(0, sys.argv[2])
        from pathlib import Path
        from admission import Policy, Releases

        PAGE = 4096
        KEY = b'B' * 32
        root = Path(sys.argv[1])
        mode = sys.argv[3]
        arg4 = sys.argv[4] if len(sys.argv) > 4 else ''
        crash_after = int(arg4) if mode == 'crash' else 0

        class FileMedia:
            def __init__(self, base, slots):
                self.root = Path(base); self.slots = slots
                self.root.mkdir(parents=True, exist_ok=True)
            def write(self, slot, data):
                final = self.root / ('%04d.page' % slot)
                tmp = self.root / ('.%s.tmp' % slot)
                with open(tmp, 'wb') as handle:
                    handle.write(data); handle.flush(); os.fsync(handle.fileno())
                os.replace(tmp, final)
                fd = os.open(self.root, os.O_RDONLY)
                os.fsync(fd); os.close(fd)
            def read(self, slot):
                return (self.root / ('%04d.page' % slot)).read_bytes()

        class CrashMedia(FileMedia):
            def __init__(self, base, slots, crash_after):
                super().__init__(base, slots)
                self.crash_after = crash_after
                self.writes = 0
            def write(self, slot, data):
                super().write(slot, data)          # durable first
                self.writes += 1
                if self.writes >= self.crash_after:
                    os._exit(17)                    # exit before return

        policies = {'east': Policy({'builder': KEY}, 1),
                    'west': Policy({'builder': KEY}, 1)}
        rel = Releases(root / 'catalog.db', policies)
        media = FileMedia(root / 'media', 8)
        if mode == 'retain':
            rel.retain_point('snap', ['east', 'west'], media)
            print('retained')
        elif mode == 'crash':
            rel.retain_point('snap', ['east', 'west'],
                             CrashMedia(root / 'media', 8, crash_after))
        elif mode == 'restore':
            import json
            raw = json.loads((root / 'expected.json').read_text())
            expected = {channel: tuple(identity) for channel, identity in raw.items()}
            print(rel.restore_point(arg4, expected, media))
    ''')

    def _build_baseline(self, root):
        root = Path(root)
        rel, _db = self.make_releases(root)
        media = FileMedia(root / 'media', 8)
        point_bodies = {}
        for index, name in enumerate(('p0', 'p1', 'p2', 'p3')):
            bodies = self.seed(rel, ('east', 'west'), seed=40 + index)
            rel.retain_point(name, ['east', 'west'], media)
            point_bodies[name] = bodies
        slots_by_point = {}
        for name in ('p0', 'p1', 'p2', 'p3'):
            slots_by_point[name] = [
                r[0] for r in sqlite3.connect(rel.database).execute(
                    'SELECT slot FROM retain_pages WHERE point=? ORDER BY '
                    'channel, page_no', (name,))]
        return rel, media, point_bodies, slots_by_point

    def _run_driver(self, root, mode, *extra):
        return subprocess.run(
            [sys.executable, '-I', '-c', self.DRIVER, str(root),
             str(PROJECT), mode, *map(str, extra)],
            capture_output=True, text=True)

    def test_full_quota_workflow_with_fragmented_frees_and_crashes(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            rel, media, point_bodies, slots_by_point = self._build_baseline(root)
            # Every point took two distinct slots and all eight are occupied.
            self.assertEqual(
                sorted(slot for slots in slots_by_point.values() for slot in slots),
                list(range(8)))
            # Pick two points whose freed slots do not form one run.
            drop_names = None
            from itertools import combinations
            for first, second in combinations(slots_by_point, 2):
                freed = sorted(set(slots_by_point[first]
                                   + slots_by_point[second]))
                if any(freed[i + 1] != freed[i] + 1
                       for i in range(len(freed) - 1)):
                    drop_names = (first, second)
                    freed_slots = freed
                    break
            self.assertIsNotNone(drop_names)
            kept = [name for name in slots_by_point if name not in drop_names]
            for name in drop_names:
                self.assertTrue(rel.drop_point(name))
            used = {r[0] for r in sqlite3.connect(rel.database).execute(
                'SELECT slot FROM retain_pages')}
            self.assertEqual(used, set(range(8)) - set(freed_slots))

            # Publish the snapshot to save: two channels, two pages each.
            snapshot = {
                'east': artifact(2 * PAGE, seed=60),
                'west': artifact(2 * PAGE, seed=61),
            }
            publish(rel, 'east', 'snap', snapshot['east'])
            publish(rel, 'west', 'snap', snapshot['west'])

            # Success scenario first: four pages fill the fragmented space.
            receipt = rel.retain_point('snap', ['east', 'west'], media)
            self.assertEqual(
                sorted(item[3] for item in receipt), [2 * PAGE, 2 * PAGE])
            self.assertEqual(
                {r[0] for r in sqlite3.connect(rel.database).execute(
                    'SELECT slot FROM retain_pages')}, set(range(8)))

            # A further name at full capacity is refused; old points survive.
            with self.assertRaises(RollbackDenied) as cm:
                rel.retain_point('extra', ['east'], media)
            self.assertEqual(cm.exception.reason, 'no_capacity')
            for name in kept:
                expected = {ch: active_identity(rel, ch)
                            for ch in ('east', 'west')}
                rel.restore_point(name, expected, media)
                for channel in ('east', 'west'):
                    self.assertEqual(
                        rel.read(channel),
                        ('v1', point_bodies[name][channel]))
                publish(rel, 'east', 'snap', snapshot['east'])
                publish(rel, 'west', 'snap', snapshot['west'])

            # Reproduce every crash point: durable page write completed, the
            # media.write call has not returned, then the process exits.
            for crash_after in (1, 2, 3, 4):
                crash_root = Path(tmp) / f'crash-{crash_after}'
                crash_root.mkdir()
                self._build_baseline(crash_root)
                for name in drop_names:
                    Releases(crash_root / 'catalog.db',
                             dict(rel._policies)).drop_point(name)
                crash_rel = Releases(crash_root / 'catalog.db',
                                     dict(rel._policies))
                publish(crash_rel, 'east', 'snap', snapshot['east'])
                publish(crash_rel, 'west', 'snap', snapshot['west'])
                result = self._run_driver(crash_root, 'crash', crash_after)
                self.assertEqual(result.returncode, 17, result.stderr)

                reopened = Releases(crash_root / 'catalog.db',
                                    dict(rel._policies))
                reopened_media = FileMedia(crash_root / 'media', 8)
                # The unfinished point is invisible and cannot be restored.
                with self.assertRaises(RollbackDenied) as cm:
                    reopened.restore_point(
                        'snap',
                        {ch: active_identity(reopened, ch)
                         for ch in ('east', 'west')}, reopened_media)
                self.assertEqual(cm.exception.reason, 'missing_point')
                # Both surviving original points restore whole, byte exact.
                for name in kept:
                    expected = {ch: active_identity(reopened, ch)
                                for ch in ('east', 'west')}
                    reopened.restore_point(name, expected, reopened_media)
                    for channel in ('east', 'west'):
                        self.assertEqual(
                            reopened.read(channel),
                            ('v1', point_bodies[name][channel]))
                    publish(reopened, 'east', 'snap', snapshot['east'])
                    publish(reopened, 'west', 'snap', snapshot['west'])

                # Retry the same four-page snapshot: orphaned slots are
                # reclaimed and the save now succeeds.
                retry_receipt = reopened.retain_point(
                    'snap', ['east', 'west'], reopened_media)
                self.assertEqual(
                    tuple(item[2] for item in retry_receipt),
                    (sha(snapshot['east']), sha(snapshot['west'])))
                for name in kept:
                    expected = {ch: active_identity(reopened, ch)
                                for ch in ('east', 'west')}
                    reopened.restore_point(name, expected, reopened_media)
                    for channel in ('east', 'west'):
                        self.assertEqual(
                            reopened.read(channel),
                            ('v1', point_bodies[name][channel]))
                    publish(reopened, 'east', 'snap', snapshot['east'])
                    publish(reopened, 'west', 'snap', snapshot['west'])

    def test_restore_runs_from_a_separate_process(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            rel, _media, point_bodies, _slots = self._build_baseline(root)
            (root / 'expected.json').write_text(json.dumps(
                {ch: active_identity(rel, ch) for ch in ('east', 'west')}))
            result = self._run_driver(root, 'restore', 'p0')
            self.assertEqual(result.returncode, 0, result.stderr)
            reopened = Releases(rel.database, dict(rel._policies))
            for channel in ('east', 'west'):
                self.assertEqual(
                    reopened.read(channel), ('v1', point_bodies['p0'][channel]))


class AcceptanceDualChannelTests(RollbackTestBase):
    """Acceptance scenario 2: policy refusal, racing publish and batch read."""

    CHANNEL_KEYS = {
        'east': {'builder': b'E' * 32},
        'west': {'builder': b'W' * 32},
    }

    def make_releases(self, root, channels=('east', 'west'), threshold=1,
                      signers=('builder',)):
        db = Path(root) / 'catalog.db'
        policies = {
            channel: Policy(self.CHANNEL_KEYS[channel], threshold)
            for channel in channels}
        return Releases(db, policies), db

    def seed(self, releases, channels, seed, **kwargs):
        kwargs.setdefault('keys', self.CHANNEL_KEYS)
        return super().seed(releases, channels, seed, **kwargs)

    def test_policy_then_stale_then_successful_dual_channel_rollback(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            rel, _db = self.make_releases(root)
            old = self.seed(rel, ('east', 'west'), seed=50)
            media = MemoryMedia(16)
            rel.retain_point('p1', ['east', 'west'], media)
            old_proofs = {ch: active_proofs(rel, ch) for ch in ('east', 'west')}
            expected = {ch: active_identity(rel, ch)
                        for ch in ('east', 'west')}

            # Only west's trust changes: its retained builder endorsement is
            # now refused while east still verifies.
            strict = Releases(rel.database, {
                'east': Policy(self.CHANNEL_KEYS['east'], 1),
                'west': Policy({'reviewer': KEYS['reviewer']}, 1),
            })
            with self.assertRaises(RollbackDenied) as cm:
                strict.restore_point('p1', expected, media)
            self.assertEqual(cm.exception.reason, 'policy_rejected')
            self.assertEqual(
                {ch: active_identity(rel, ch) for ch in ('east', 'west')},
                expected)

            # An independent instance republishes west at the first media
            # read: same revision name and length, different bytes/proofs.
            independent = artifact(PAGE, seed=91)
            west_key = self.CHANNEL_KEYS['west']['builder']
            new_tag = proof(west_key, 'west', 'v1', sha(independent))

            class RacingMedia(MemoryMedia):
                def read(self, slot):
                    page = super().read(slot)
                    if len(self.read_log) == 1:
                        other = Releases(rel.database, dict(rel._policies))
                        target = root / 'west-independent.bin'
                        target.write_bytes(independent)
                        other.publish('west', 'v1', target,
                                      {'builder': new_tag})
                    return page

            racing = RacingMedia(16)
            racing.pages = dict(media.pages)
            with self.assertRaises(RollbackDenied) as cm:
                rel.restore_point('p1', expected, racing)
            self.assertEqual(cm.exception.reason, 'stale_active')
            self.assertEqual(rel.read('east'), ('v1', old['east']))
            self.assertEqual(rel.read('west'), ('v1', independent))

            # Re-confirm the new active identity and roll back in one shot.
            confirmed = {ch: active_identity(rel, ch)
                         for ch in ('east', 'west')}
            receipt = rel.restore_point('p1', confirmed, media)
            self.assertEqual(
                tuple(item[2] for item in receipt),
                (sha(old['east']), sha(old['west'])))
            for channel in ('east', 'west'):
                self.assertEqual(rel.read(channel), ('v1', old[channel]))
                self.assertEqual(active_proofs(rel, channel), old_proofs[channel])

            sink = CollectSink()
            batch_receipt = rel.read_batch(['west', 'east'], sink,
                                           work_dir=root)
            self.assertFalse(sink.aborted)
            self.assertEqual(
                [item[0] for item in batch_receipt], ['east', 'west'])
            self.assertEqual(bytes(sink.parts['east']), old['east'])
            self.assertEqual(bytes(sink.parts['west']), old['west'])

            # members_mismatch and missing_point refusals change nothing.
            before = {ch: active_identity(rel, ch) for ch in ('east', 'west')}
            with self.assertRaises(RollbackDenied) as cm:
                rel.restore_point(
                    'p1', {'east': before['east']}, media)
            self.assertEqual(cm.exception.reason, 'members_mismatch')
            self.assertTrue(rel.drop_point('p1'))
            with self.assertRaises(RollbackDenied) as cm:
                rel.restore_point('p1', before, media)
            self.assertEqual(cm.exception.reason, 'missing_point')
            self.assertEqual(
                {ch: active_identity(rel, ch) for ch in ('east', 'west')},
                before)


if __name__ == '__main__':
    unittest.main(verbosity=2)
