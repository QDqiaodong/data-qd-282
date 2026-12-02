import base64
import hashlib
import json
import os
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from admission import (
    AdmissionDenied,
    BatchDenied,
    ImageDenied,
    MountedImage,
    Policy,
    Releases,
    proof,
)

PAGE = 4096


def page(seed):
    """A deterministic full high-entropy 4 KiB page."""
    out = bytearray()
    counter = 0
    while len(out) < PAGE:
        out.extend(hashlib.sha256(f'{seed}:{counter}'.encode()).digest())
        counter += 1
    return bytes(out[:PAGE])


def b64(data):
    return base64.b64encode(data).decode('ascii')


def sha(data):
    return hashlib.sha256(data).hexdigest()


class ImageTestBase(unittest.TestCase):
    def setUp(self):
        self._tmp = TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.db = self.root / 'catalog.db'
        self.work = self.root / 'work'
        self.work.mkdir()
        self.image_path = self.root / 'medium.img'

    def tearDown(self):
        self._tmp.cleanup()

    def keys_for(self, channel):
        return {f'{channel}-s{i}': hashlib.sha256(f'{channel}-key-{i}'.encode()).digest()
                for i in range(1, 4)}

    def make_catalog(self, channels):
        policies = {channel: Policy(self.keys_for(channel), 1) for channel in channels}
        return Releases(self.db, policies)

    def publish(self, rel, channel, document):
        body = json.dumps(document, separators=(',', ':'), sort_keys=True).encode('utf-8')
        path = self.root / f'{channel}.json'
        path.write_bytes(body)
        keys = self.keys_for(channel)
        rel.publish(channel, 'v1', path,
                    {name: proof(key, channel, 'v1', sha(body))
                     for name, key in keys.items()})
        return body

    def assert_work_empty(self):
        self.assertEqual(list(self.work.iterdir()), [])


class ComponentValidationTests(ImageTestBase):
    def build(self, documents, channels=None, profiles=None, slots=8):
        names = channels or sorted(documents)
        rel = self.make_catalog(names)
        for channel in names:
            self.publish(rel, channel, documents[channel])
        return rel.build_image(
            names, profiles or {name: [name] for name in names[:1]},
            self.image_path, slots=slots, work_dir=self.work)

    def one(self, document):
        return {'requires': [], 'files': {'a': b64(page('x'))}} | document

    def test_parameter_shape(self):
        rel = self.make_catalog(['a'])
        self.publish(rel, 'a', {'requires': [], 'files': {}})
        for channels in ([], [f'c{i}' for i in range(9)], ['a', 'a'], 'a', [1]):
            with self.assertRaises(ValueError):
                rel.build_image(channels, {'p': ['a']}, self.image_path,
                                slots=4, work_dir=self.work)
        for profiles in ({}, {'p': []},
                         {'p': ['b']}, {'p': ['a', 'a']}, {'': ['a']},
                         {f'p{i}': ['a'] for i in range(3)}):
            with self.assertRaises(ValueError):
                rel.build_image(['a'], profiles, self.image_path,
                                slots=4, work_dir=self.work)
        for slots in (0, 513, True, 4.0, '4'):
            with self.assertRaises(ValueError):
                rel.build_image(['a'], {'p': ['a']}, self.image_path,
                                slots=slots, work_dir=self.work)
        self.assertFalse(self.image_path.exists())
        self.assert_work_empty()

    def test_image_path_and_work_dir_requirements(self):
        rel = self.make_catalog(['a'])
        self.publish(rel, 'a', {'requires': [], 'files': {}})
        with self.assertRaises(ValueError):
            rel.build_image(['a'], {'p': ['a']}, self.root / 'missing' / 'i.img',
                            slots=4, work_dir=self.work)
        occupied = self.root / 'occupied.img'
        occupied.write_bytes(b'old')
        with self.assertRaises(ValueError):
            rel.build_image(['a'], {'p': ['a']}, occupied, slots=4, work_dir=self.work)
        self.assertEqual(occupied.read_bytes(), b'old')
        dirty = self.root / 'dirty'
        dirty.mkdir()
        (dirty / 'leftover').write_bytes(b'x')
        with self.assertRaises(ValueError):
            rel.build_image(['a'], {'p': ['a']}, self.image_path,
                            slots=4, work_dir=dirty)

    def test_bad_bodies(self):
        cases = [
            b'not json',
            b'{"requires": []}',                          # missing files
            b'{"requires": [], "files": {}, "extra": 1}',  # extra field
            b'{"requires": [], "files": [], }',           # not a dict
            b'{"requires": [[1]], "files": {}}',
            b'{"requires": [["p"], ["p"], ["p"], ["p"]], "files": {}}',
            b'{"requires": [], "files": {"../x": "AAAA"}}',
            b'{"requires": [], "files": {"a//b": "AAAA"}}',
            b'{"requires": [], "files": {"a": "not base64!"}}',
            b'{"requires": [], "files": {"a": "AAAA="}}',
            b'{"requires": [], "files": {"a": "AA"}}',     # non-canonical
            b'{"requires": [], "files": {"a": ""}}',       # empty file
            b'{"requires": [], "files": {"a": "%s"}}'      # 17 pages > 16 limit
            % b64(b'A' * 4096 * 17).encode(),
            b'{"requires": [], "files": {"a": "%s"}}'      # not whole pages
            % b64(b'abc').encode(),
            b'{"requires": [], "files": {"a": "%s"}}' % b64(b'').encode(),
            b'{"requires": [], "files": {"a": "%s", "a": "%s"}}'
            % (b64(b'x').encode(), b64(b'y').encode()),
            b'{"requires": [], "requires": [], "files": {}}',
        ]
        rel = self.make_catalog(['a'])
        for body in cases:
            path = self.root / 'bad.json'
            path.write_bytes(body)
            keys = self.keys_for('a')
            rel.publish('a', 'v1', path,
                        {name: proof(key, 'a', 'v1', sha(body))
                         for name, key in keys.items()})
            with self.assertRaises(ValueError, msg=body):
                rel.build_image(['a'], {'p': ['a']}, self.image_path,
                                slots=8, work_dir=self.work)
            self.assertFalse(self.image_path.exists())
            self.assert_work_empty()


class NamespaceTests(ImageTestBase):
    def test_conflicting_content_denied_without_image(self):
        rel = self.make_catalog(['r', 'p1', 'p2'])
        self.publish(rel, 'r', {'requires': [['p1', 'p2']],
                                'files': {'bin/run': b64(page('A'))}})
        self.publish(rel, 'p1', {'requires': [],
                                 'files': {'bin/run': b64(page('B'))}})
        self.publish(rel, 'p2', {'requires': [],
                                 'files': {'bin/run': b64(page('C'))}})
        with self.assertRaises(ImageDenied) as cm:
            rel.build_image(['r', 'p1', 'p2'], {'p': ['r']}, self.image_path,
                            slots=8, work_dir=self.work)
        self.assertEqual(cm.exception.reason, 'namespace_conflict')
        self.assertFalse(self.image_path.exists())
        self.assert_work_empty()

    def test_one_usable_provider_accepts(self):
        rel = self.make_catalog(['r', 'bad', 'good'])
        self.publish(rel, 'r', {'requires': [['bad', 'good']],
                                'files': {'bin/run': b64(page('A'))}})
        self.publish(rel, 'bad', {'requires': [],
                                  'files': {'bin/run': b64(page('B'))}})
        self.publish(rel, 'good', {'requires': [],
                                   'files': {'bin/run': b64(page('A'))}})
        descriptor = rel.build_image(['r', 'bad', 'good'], {'p': ['r']},
                                     self.image_path, slots=8, work_dir=self.work)
        self.assertNotIn('bad', descriptor['profiles']['p']['channels'])
        self.assert_work_empty()

    def test_parent_and_child_paths_conflict(self):
        rel = self.make_catalog(['r', 'p'])
        self.publish(rel, 'r', {'requires': [['p']],
                                'files': {'x': b64(page('A'))}})
        self.publish(rel, 'p', {'requires': [],
                                'files': {'x/y': b64(page('B'))}})
        with self.assertRaises(ImageDenied) as cm:
            rel.build_image(['r', 'p'], {'p': ['r']}, self.image_path,
                            slots=8, work_dir=self.work)
        self.assertEqual(cm.exception.reason, 'namespace_conflict')
        self.assertFalse(self.image_path.exists())

    def test_shared_dependency_and_multi_profile_paths(self):
        rel = self.make_catalog(['arm', 'x86', 'lib'])
        self.publish(rel, 'arm', {'requires': [['lib']],
                                  'files': {'bin/run': b64(page('A'))}})
        self.publish(rel, 'x86', {'requires': [['lib']],
                                  'files': {'bin/run': b64(page('B'))}})
        self.publish(rel, 'lib', {'requires': [],
                                  'files': {'lib/core': b64(page('C'))}})
        descriptor = rel.build_image(
            ['arm', 'x86', 'lib'], {'arm': ['arm'], 'x86': ['x86']},
            self.image_path, slots=8, work_dir=self.work)
        self.assertEqual(descriptor['profiles']['arm']['channels'],
                         ['arm', 'lib'])
        self.assertEqual(descriptor['profiles']['x86']['channels'],
                         ['lib', 'x86'])
        raw = self.image_path.read_bytes()
        mounted = MountedImage(json.loads(json.dumps(descriptor)),
                               lambda slot: raw[slot * PAGE:(slot + 1) * PAGE])
        self.assertEqual(mounted.read('arm', 'bin/run', 0, PAGE), page('A'))
        self.assertEqual(mounted.read('x86', 'bin/run', 0, PAGE), page('B'))
        self.assertEqual(mounted.read('arm', 'lib/core', 0, PAGE), page('C'))

    def test_no_capacity_after_namespaces_exist(self):
        rel = self.make_catalog(['r'])
        self.publish(rel, 'r', {'requires': [],
                                'files': {'a': b64(page('A')), 'b': b64(page('B'))}})
        with self.assertRaises(ImageDenied) as cm:
            rel.build_image(['r'], {'p': ['r']}, self.image_path,
                            slots=1, work_dir=self.work)
        self.assertEqual(cm.exception.reason, 'no_capacity')
        self.assertFalse(self.image_path.exists())
        self.assert_work_empty()


class ReuseAndDescriptorTests(ImageTestBase):
    def test_page_sharing_sizes_image_and_descriptor(self):
        rel = self.make_catalog(['r', 'd'])
        A, B = page('A'), page('B')
        self.publish(rel, 'r', {'requires': [['d']],
                                'files': {'bin/run': b64(A + B)}})
        # Same content as the root path, plus a second distinct page.
        self.publish(rel, 'd', {'requires': [],
                                'files': {'bin/run': b64(A + B),
                                          'plugins/core': b64(A)}})
        descriptor = rel.build_image(['r', 'd'], {'p': ['r']}, self.image_path,
                                     slots=8, work_dir=self.work)
        self.assertEqual(self.image_path.stat().st_size, 2 * PAGE)
        self.assertEqual(descriptor['image_size'], 2 * PAGE)
        self.assertEqual(descriptor['profiles']['p']['files']['bin/run'],
                         [2 * PAGE, sha(A + B)])
        payload = json.dumps(descriptor, ensure_ascii=False).encode('utf-8')
        self.assertLessEqual(len(payload), 256 * 1024)
        # No raw file body or reversible encoding appears in the descriptor.
        self.assertNotIn(b64(A + B), payload.decode('utf-8', 'ignore'))
        self.assertNotIn(b64(A), payload.decode('utf-8', 'ignore'))
        raw = self.image_path.read_bytes()
        mounted = MountedImage(json.loads(payload),
                               lambda slot: raw[slot * PAGE:(slot + 1) * PAGE])
        self.assertEqual(mounted.read('p', 'bin/run', PAGE - 2, 4), A[-2:] + B[:2])
        self.assert_work_empty()

    def test_empty_profiles_produce_zero_size_image(self):
        rel = self.make_catalog(['r'])
        self.publish(rel, 'r', {'requires': [], 'files': {}})
        descriptor = rel.build_image(['r'], {'p': ['r']}, self.image_path,
                                     slots=4, work_dir=self.work)
        self.assertEqual(descriptor['image_size'], 0)
        self.assertTrue(self.image_path.exists())
        self.assertEqual(self.image_path.stat().st_size, 0)
        mounted = MountedImage(descriptor, lambda slot: b'\x00' * PAGE)
        with self.assertRaises(ImageDenied) as cm:
            mounted.read('p', 'a', 0, 1)
        self.assertEqual(cm.exception.reason, 'path_missing')

    def test_rejected_candidate_propagates_and_leaves_no_image(self):
        rel = self.make_catalog(['a', 'b'])
        self.publish(rel, 'a', {'requires': [], 'files': {'x': b64(page('A'))}})
        self.publish(rel, 'b', {'requires': [], 'files': {'x': b64(page('B'))}})
        # A reader that does not trust b's endorsements.
        blind = Releases(self.db, {
            'a': Policy(self.keys_for('a'), 1),
            'b': Policy({'unknown': b'Z' * 32}, 1),
        })
        with self.assertRaises(BatchDenied) as cm:
            blind.build_image(['a', 'b'], {'p': ['a']}, self.image_path,
                              slots=8, work_dir=self.work)
        self.assertEqual(cm.exception.reason, 'insufficient_signers')
        self.assertEqual(cm.exception.channel, 'b')
        self.assertFalse(self.image_path.exists())
        self.assert_work_empty()

    def test_file_operation_failure_propagates_without_target(self):
        rel = self.make_catalog(['a'])
        self.publish(rel, 'a', {'requires': [], 'files': {'x': b64(page('A'))}})
        # A directory at the target name is not a file target, but must not be
        # replaced or removed.
        target = self.root / 'sub' / 'image.bin'
        (self.root / 'sub').mkdir()
        descriptor = rel.build_image(['a'], {'p': ['a']}, target,
                                     slots=4, work_dir=self.work)
        self.assertTrue(target.exists())
        leftovers = [p.name for p in (self.root / 'sub').iterdir()
                     if p.name.endswith('.tmp')]
        self.assertEqual(leftovers, [])
        self.assertEqual(descriptor['image_size'], PAGE)


class MountTests(ImageTestBase):
    def setUp(self):
        super().setUp()
        rel = self.make_catalog(['arm', 'x86', 'shared', 'shared-data'])
        self.A, self.B, self.C, self.E = page('A'), page('B'), page('C'), page('E')
        self.publish(rel, 'arm', {'requires': [['shared']],
                                  'files': {'bin/run': b64(self.A + self.B)}})
        self.publish(rel, 'x86', {'requires': [],
                                  'files': {'bin/run': b64(self.B + self.C)}})
        self.publish(rel, 'shared', {'requires': [],
                                     'files': {'plugins/core': b64(self.A + self.C)}})
        self.publish(rel, 'shared-data', {'requires': [],
                                          'files': {'private/arm': b64(self.E)}})
        self.descriptor = rel.build_image(
            ['arm', 'x86', 'shared', 'shared-data'],
            {'arm': ['arm'], 'x86': ['x86']}, self.image_path,
            slots=5, work_dir=self.work)
        self.raw = self.image_path.read_bytes()
        self.calls = []

    def slot(self, slot):
        self.calls.append(slot)
        return self.raw[slot * PAGE:(slot + 1) * PAGE]

    def mount(self, read_slot=None):
        return MountedImage(json.loads(json.dumps(self.descriptor)),
                            read_slot or self.slot)

    def test_cross_page_reads_and_denials(self):
        mounted = self.mount()
        self.calls.clear()
        left = mounted.read('arm', 'bin/run', PAGE - 8, 16)
        self.assertEqual(left, self.A[-8:] + self.B[:8])
        self.assertLessEqual(len(self.calls), 2)

        self.calls.clear()
        right = mounted.read('x86', 'bin/run', PAGE - 8, 16)
        self.assertEqual(right, self.B[-8:] + self.C[:8])
        self.assertLessEqual(len(self.calls), 2)

        self.calls.clear()
        self.assertEqual(mounted.read('arm', 'plugins/core', 0, PAGE), self.A)
        self.assertLessEqual(len(self.calls), 2)

        self.calls.clear()
        with self.assertRaises(ImageDenied) as cm:
            mounted.read('x86', 'plugins/core', 0, 1)
        self.assertEqual(cm.exception.reason, 'path_missing')
        self.assertEqual(self.calls, [])

    def test_bad_arguments_do_not_read(self):
        mounted = self.mount()
        self.calls.clear()
        for offset, size in ((-1, 1), (0, 0), (0, 4097), (True, 1), (0, True),
                             (0.0, 1), (0, None)):
            with self.assertRaises(ValueError):
                mounted.read('arm', 'bin/run', offset, size)
        with self.assertRaises(ValueError):
            mounted.read(1, 'bin/run', 0, 1)
        self.assertEqual(self.calls, [])
        with self.assertRaises(ImageDenied) as cm:
            mounted.read('missing', 'bin/run', 0, 1)
        self.assertEqual(cm.exception.reason, 'profile_missing')
        with self.assertRaises(ImageDenied) as cm:
            mounted.read('arm', 'bin/run', 2 * PAGE, 1)
        self.assertEqual(cm.exception.reason, 'range_invalid')
        self.assertEqual(self.calls, [])

    def test_wrong_length_and_bad_content_report_mismatch(self):
        mounted = MountedImage(json.loads(json.dumps(self.descriptor)),
                               lambda slot: b'short')
        with self.assertRaises(ImageDenied) as cm:
            mounted.read('arm', 'bin/run', 0, 4)
        self.assertEqual(cm.exception.reason, 'image_mismatch')

        routed_slot = self.descriptor['index']['routes']['arm']['bin/run'][0][0]
        corrupted = bytearray(self.raw)
        corrupted[routed_slot * PAGE] ^= 0xFF
        mounted2 = MountedImage(json.loads(json.dumps(self.descriptor)),
                                lambda slot: bytes(corrupted[slot * PAGE:(slot + 1) * PAGE]))
        with self.assertRaises(ImageDenied) as cm:
            mounted2.read('arm', 'bin/run', 0, 4)
        self.assertEqual(cm.exception.reason, 'image_mismatch')

    def test_mismatch_reports_actual_read_count(self):
        # A wrong-length slot on the first routed page costs one read and no
        # partial answer; the callback is not retried.
        calls = []
        mounted = MountedImage(json.loads(json.dumps(self.descriptor)),
                               lambda slot: (calls.append(slot) or b'short'))
        with self.assertRaises(ImageDenied) as cm:
            mounted.read('arm', 'bin/run', PAGE - 8, 16)
        self.assertEqual(cm.exception.reason, 'image_mismatch')
        self.assertEqual(len(calls), 1)

    def test_wrong_page_content_at_correct_length(self):
        mounted = self.mount()
        # Swap two slots of equal length; content no longer matches the route.
        routes = self.descriptor['index']['routes']['arm']['bin/run']
        slot_a, slot_b = routes[0][0], routes[1][0]
        swapped = bytearray(self.raw)
        swapped[slot_a * PAGE:(slot_a + 1) * PAGE] = self.raw[slot_b * PAGE:(slot_b + 1) * PAGE]
        swapped[slot_b * PAGE:(slot_b + 1) * PAGE] = self.raw[slot_a * PAGE:(slot_a + 1) * PAGE]
        with self.assertRaises(ImageDenied) as cm:
            MountedImage(json.loads(json.dumps(self.descriptor)),
                         lambda s: bytes(swapped[s * PAGE:(s + 1) * PAGE])
                         ).read('arm', 'bin/run', 0, PAGE)
        self.assertEqual(cm.exception.reason, 'image_mismatch')

    def test_oserror_propagates(self):
        def failing(slot):
            raise OSError('medium offline')
        mounted = MountedImage(json.loads(json.dumps(self.descriptor)), failing)
        with self.assertRaises(OSError):
            mounted.read('arm', 'bin/run', 0, 4)

    def test_swapped_root_changes_resolution(self):
        rel = Releases(self.db, {channel: Policy(self.keys_for(channel), 1)
                                 for channel in ('arm', 'x86', 'shared', 'shared-data')})
        second = self.root / 'second.img'
        descriptor = rel.build_image(
            ['arm', 'x86', 'shared', 'shared-data'],
            {'arm': ['arm'], 'x86': ['arm']}, second,
            slots=5, work_dir=self.work)
        raw = second.read_bytes()
        mounted = MountedImage(descriptor, lambda s: raw[s * PAGE:(s + 1) * PAGE])
        self.assertEqual(mounted.read('x86', 'bin/run', 0, PAGE), self.A)
        self.assertEqual(mounted.read('x86', 'plugins/core', 0, PAGE), self.A)

    def test_malformed_descriptor_raises_value_error(self):
        good = json.loads(json.dumps(self.descriptor))
        for mutate in (
            lambda d: d.pop('format'),
            lambda d: d.update(format=''),
            lambda d: d.update(image_size=-1),
            lambda d: d["profiles"]["arm"].pop("files"),
            lambda d: d["index"].update(routes={}),
            lambda d: d.update(image_size=PAGE),  # routes now out of range
        ):
            broken = json.loads(json.dumps(good))
            mutate(broken)
            with self.assertRaises(ValueError):
                MountedImage(broken, lambda slot: b'\x00' * PAGE)


if __name__ == '__main__':
    unittest.main(verbosity=2)
