"""Minimal runnable example of the Releases delta path.

Run:  python3 -B delta_example.py

It builds a 64 KiB base artifact and an equal-length target that changes two
4 KiB pages, publishes the base with one endorsement, receives only the two
changed pages through short-read sources, restarts with a brand-new Releases
instance (the same thing a new process would do with the same database and
work_dir), activates the target under a two-signer policy, and reads it back
on a fresh instance.  It also shows the stale_base -> discard -> redo path.
"""
import hashlib
import tempfile
from pathlib import Path

from admission import DeltaDenied, Policy, Releases, proof

PAGE = 4096
CHANNEL = 'edge'
KEYS = {'builder': b'B' * 32, 'reviewer': b'R' * 32}


def sha(data):
    return hashlib.sha256(data).hexdigest()


class ShortPageSource:
    """A page source that only returns a few bytes per read (short reads)."""

    def __init__(self, page, chunk=11):
        self._page = page
        self._pos = 0
        self._chunk = chunk

    def read(self, n):
        if self._pos >= len(self._page):
            return b''
        take = min(n, self._chunk, len(self._page) - self._pos)
        out = self._page[self._pos:self._pos + take]
        self._pos += take
        return out


def main():
    root = Path(tempfile.mkdtemp(prefix='delta-example-'))
    db, work = root / 'catalog.db', root / 'work'
    work.mkdir()

    size = 16 * PAGE  # 64 KiB, 16 pages
    changed = [3, 12]
    base = bytes((i * 7 + 3) & 0xFF for i in range(size))
    target = bytearray(base)
    for p in changed:
        target[p * PAGE:(p + 1) * PAGE] = bytes((0x5A ^ (p + i)) & 0xFF for i in range(PAGE))
    target = bytes(target)

    base_path = root / 'base.bin'
    base_path.write_bytes(base)
    base_digest, target_digest = sha(base), sha(target)

    # The base carries one valid endorsement; publish with a threshold-1 policy.
    publisher = Releases(db, {CHANNEL: Policy(KEYS, 1)})
    publisher.publish(
        CHANNEL, 'base-v1', base_path,
        {'builder': proof(KEYS['builder'], CHANNEL, 'base-v1', base_digest)})

    # The offer describes exactly the two changed target pages and the three...
    # here two target endorsements (builder + reviewer), threshold 2.
    offer = {
        'channel': CHANNEL,
        'base_revision': 'base-v1',
        'target_revision': 'target-v1',
        'base_digest': base_digest,
        'target_digest': target_digest,
        'size': size,
        'pages': {p: sha(target[p * PAGE:(p + 1) * PAGE]) for p in changed},
        'attestations': {
            name: proof(KEYS[name], CHANNEL, 'target-v1', target_digest)
            for name in KEYS
        },
    }

    # First transfer call: pieces may arrive out of order; short reads are fine.
    serving = Releases(db, {CHANNEL: Policy(KEYS, 2)})
    confirmed = serving.receive_delta(
        offer,
        [(changed[1], ShortPageSource(target[12 * PAGE:13 * PAGE])),
         (changed[0], ShortPageSource(target[3 * PAGE:4 * PAGE]))],
        work_dir=work,
        after_confirm=lambda p: print(f'  confirmed page {p} (durable)'))
    print('first call returned confirmed pages:', confirmed)

    # --- Simulated process restart: a fresh instance, same db and work_dir. ---
    restarted = Releases(db, {CHANNEL: Policy(KEYS, 2)})
    print('progress after restart:', restarted.receive_delta(offer, [], work_dir=work))

    def forbidden_read(n):
        raise AssertionError('confirmed page source must not be read again')

    # Re-listing an already confirmed page keeps it and never touches source.
    confirmed = restarted.receive_delta(
        offer, [(changed[0], type('S', (), {'read': staticmethod(forbidden_read)})())],
        work_dir=work)
    print('resume call returned:', confirmed)

    revision, digest = restarted.activate_delta(offer, work_dir=work)
    print('activated:', revision, digest[:16], '...')

    # A brand-new instance with no work_dir/offer reads the complete artifact.
    reader = Releases(db, {CHANNEL: Policy(KEYS, 2)})
    got_rev, got_bytes = reader.read(CHANNEL)
    assert (got_rev, got_bytes) == ('target-v1', target)
    print('fresh read ok:', got_rev, sha(got_bytes)[:16], '...')

    # --- Recovery pattern: a second, partial transfer is overtaken by an
    #     independent ordinary publish; detect stale_base and discard it. ---
    next_page = 5
    target2 = bytearray(target)
    target2[next_page * PAGE:(next_page + 1) * PAGE] = bytes(
        (0x2B ^ (next_page + i)) & 0xFF for i in range(PAGE))
    target2 = bytes(target2)
    offer2 = {
        'channel': CHANNEL,
        'base_revision': 'target-v1',  # the artifact currently active
        'target_revision': 'target2-v1',
        'base_digest': target_digest,
        'target_digest': sha(target2),
        'size': size,
        'pages': {next_page: sha(target2[next_page * PAGE:(next_page + 1) * PAGE])},
        'attestations': {'builder': proof(KEYS['builder'], CHANNEL, 'target2-v1', sha(target2))},
    }
    restarted.receive_delta(
        offer2, [(next_page, ShortPageSource(target2[next_page * PAGE:(next_page + 1) * PAGE]))],
        work_dir=work)
    print('second transfer confirmed page', next_page, '; progress stored')

    new_base = bytes((b ^ 0x55) for b in base)
    new_base_path = root / 'base-prime.bin'
    new_base_path.write_bytes(new_base)
    publisher.publish(CHANNEL, 'base-v1', new_base_path,
                      {'builder': proof(KEYS['builder'], CHANNEL, 'base-v1', sha(new_base))})

    try:
        restarted.activate_delta(offer2, work_dir=work)
    except DeltaDenied as exc:
        print('partial offer after independent publish ->', exc.reason)
        assert exc.reason == 'stale_base'

    discarded = restarted.discard_delta(offer2, work_dir=work)
    print('discard stale partial offer ->', discarded, '(progress and staging removed)')
    survivor = Releases(db, {CHANNEL: Policy(KEYS, 1)}).read(CHANNEL)
    assert survivor == ('base-v1', new_base)
    print('active artifact after discard is the independently published bytes')
    print('example data kept at:', root)
    print('DONE')


if __name__ == '__main__':
    main()
