"""Real-entry acceptance walkthrough for offline image assembly and mounting.

Run: python3 -I acceptance_image.py
"""
import base64
import hashlib
import json
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from admission import (
    BatchDenied,
    ImageDenied,
    MountedImage,
    Policy,
    Releases,
    proof,
)

PAGE = 4096


def page(seed):
    out = bytearray()
    counter = 0
    while len(out) < PAGE:
        out += hashlib.sha256(f'{seed}:{counter}'.encode()).digest()
        counter += 1
    return bytes(out[:PAGE])


def b64(blob):
    return base64.b64encode(blob).decode('ascii')


def sha(blob):
    return hashlib.sha256(blob).hexdigest()


A, B, C, D, E = (page(x) for x in 'ABCDE')
P1, P2 = page('p1'), page('p2')

root = Path(tempfile.mkdtemp(prefix='accept-image-'))
db, work = root / 'catalog.db', root / 'work'
work.mkdir()
CHANNELS = ['arm', 'x86', 'bad', 'shared', 'shared-data', 'packed', 'packed-data']
KEYS = {ch: {f'{ch}-s{i}': hashlib.sha256(f'{ch}-k{i}'.encode()).digest()
             for i in range(1, 4)} for ch in CHANNELS}
rel = Releases(db, {ch: Policy(KEYS[ch], 1) for ch in CHANNELS})


def publish(channel, document):
    body = json.dumps(document, separators=(',', ':'), sort_keys=True).encode('utf-8')
    path = root / f'{channel}.json'
    path.write_bytes(body)
    rel.publish(channel, 'v1', path,
                {name: proof(key, channel, 'v1', sha(body))
                 for name, key in KEYS[channel].items()})


# Same approved candidates serve both profiles.  arm's single dependency has
# three candidates: bad conflicts, shared and packed are each usable.
publish('arm', {'requires': [['bad', 'shared', 'packed']],
                'files': {'bin/run': b64(A + B)}})
publish('x86', {'requires': [],
                'files': {'bin/run': b64(B + C), 'private/x86': b64(D)}})
publish('bad', {'requires': [], 'files': {'bin/run': b64(C + A)}})
publish('shared', {'requires': [['shared-data']],
                   'files': {'plugins/core': b64(A + C)}})
publish('shared-data', {'requires': [], 'files': {'private/arm': b64(E)}})
# packed and packed-data expose the same two paths with the same three pages.
packed_files = {'x/a': b64(P1), 'x/b': b64(P1 + P2)}
publish('packed', {'requires': [['packed-data']], 'files': packed_files})
publish('packed-data', {'requires': [], 'files': packed_files})

image = root / 'edge.img'
descriptor = rel.build_image(CHANNELS, {'arm': ['arm'], 'x86': ['x86']},
                             image, slots=5, work_dir=work)
actual_slots = image.stat().st_size // PAGE
print('image_size', descriptor['image_size'], 'actual_slots', actual_slots,
      'work_leftovers', list(work.iterdir()))
assert actual_slots == descriptor['image_size'] // PAGE <= 5

raw = image.read_bytes()
calls = []


def slot(number):
    calls.append(number)
    return raw[number * PAGE:(number + 1) * PAGE]


mounted = MountedImage(json.loads(json.dumps(descriptor)), slot)

calls.clear()
arm_cross = mounted.read('arm', 'bin/run', PAGE - 2, 4)
arm_calls = len(calls)
calls.clear()
x86_cross = mounted.read('x86', 'bin/run', PAGE - 2, 4)
x86_calls = len(calls)
print('arm bin/run cross-page', sha(arm_cross), 'calls', arm_calls)
print('x86 bin/run cross-page', sha(x86_cross), 'calls', x86_calls)
print('  expected', sha(A[-2:] + B[:2]), sha(B[-2:] + C[:2]))
assert arm_cross == A[-2:] + B[:2]
assert x86_cross == B[-2:] + C[:2]
assert arm_calls <= 2 and x86_calls <= 2

calls.clear()
core = mounted.read('arm', 'plugins/core', 0, PAGE)
print('arm plugins/core', sha(core), 'calls', len(calls))
assert core == A

calls.clear()
try:
    mounted.read('x86', 'plugins/core', 0, 1)
except ImageDenied as denied:
    print('x86 plugins/core denied', denied.reason, 'calls', len(calls))
    assert denied.reason == 'path_missing' and calls == []

# No usable provider for arm: every candidate conflicts at bin/run.
try:
    rel.build_image(['arm', 'bad'], {'arm': ['arm']}, root / 'deny.img',
                    slots=5, work_dir=work)
except ImageDenied as denied:
    print('no-provider denial', denied.reason, 'image_exists', (root / 'deny.img').exists())
    assert denied.reason == 'namespace_conflict' and not (root / 'deny.img').exists()

# A candidate this instance cannot verify is rejected by the existing batch path.
blind = Releases(db, {'arm': Policy(KEYS['arm'], 1),
                      'bad': Policy({'z': b'Z' * 32}, 1)})
try:
    blind.build_image(['arm', 'bad'], {'arm': ['arm']}, root / 'blind.img',
                      slots=5, work_dir=work)
except BatchDenied as denied:
    print('unverifiable candidate', denied.reason, denied.channel,
          'image_exists', (root / 'blind.img').exists())
    assert denied.reason == 'insufficient_signers'
    assert not (root / 'blind.img').exists()

# Rebuild x86's root as arm's root: the new mount can read arm's provider path.
second = root / 'swapped.img'
swapped = rel.build_image(CHANNELS, {'arm': ['arm'], 'x86': ['arm']}, second,
                         slots=5, work_dir=work)
raw2 = second.read_bytes()
mounted2 = MountedImage(json.loads(json.dumps(swapped)),
                        lambda number: raw2[number * PAGE:(number + 1) * PAGE])
print('swapped x86 plugins/core', sha(mounted2.read('x86', 'plugins/core', 0, PAGE)))

# Media failure: wrong slot length -> image_mismatch with the actual read count.
bad_calls = []
short = MountedImage(json.loads(json.dumps(descriptor)),
                     lambda number: (bad_calls.append(number) or b'x'))
try:
    short.read('arm', 'bin/run', 0, 4)
except ImageDenied as denied:
    print('wrong-length slot', denied.reason, 'calls', len(bad_calls))
    assert denied.reason == 'image_mismatch' and len(bad_calls) == 1

# After the medium recovers, a fresh mount instance reads normally again.
calls.clear()
print('recovered read', sha(mounted.read('arm', 'bin/run', 0, 4)), 'calls', len(calls))
print('OK')
