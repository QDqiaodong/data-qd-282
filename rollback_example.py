"""Minimal end-to-end rollback retention point example.

Run with ``python3 -B rollback_example.py``.  It keeps two channels
(``east``/``west``) on one 8-slot paged media, retains a point, shows how a
concurrent publish produces ``stale_active`` and how to re-confirm and retry,
then releases the point.
"""
import hashlib
import tempfile
from pathlib import Path

from admission import Policy, Releases, RollbackDenied, proof

PAGE = 4096


def sha(data):
    return hashlib.sha256(data).hexdigest()


class PageMedia:
    """Caller-owned durable paged media.

    The catalog only records *which slot holds which page*.  Durability of
    each 4 KiB write (power-failure atomicity, fsync, wear-leveling, ...) is
    entirely this class's responsibility: ``Releases`` treats every returned
    write as a whole-slot, already-persistent effect and never stages body
    bytes anywhere else.
    """

    def __init__(self, slots):
        self.slots = slots
        self._pages = {}

    def write(self, slot, data):
        assert len(data) == PAGE
        self._pages[slot] = bytes(data)

    def read(self, slot):
        return self._pages[slot]


def main():
    root = Path(tempfile.mkdtemp(prefix='rollback-min-'))
    db = root / 'catalog.db'
    keys = {'builder': b'B' * 32, 'reviewer': b'R' * 32}
    rel = Releases(db, {
        'east': Policy({'builder': keys['builder']}, 1),
        'west': Policy({'builder': keys['builder']}, 1),
    })

    east_v1 = bytes((i * 7 + 1) & 0xFF for i in range(PAGE))
    west_v1 = bytes((i * 11 + 3) & 0xFF for i in range(PAGE))
    for channel, body in (('east', east_v1), ('west', west_v1)):
        item = root / f'{channel}-v1.bin'
        item.write_bytes(body)
        rel.publish(channel, 'v1', item,
                    {'builder': proof(keys['builder'], channel, 'v1', sha(body))})

    media = PageMedia(8)
    receipt = rel.retain_point('before-change', ['east', 'west'], media)
    print('retained:', [(c, r, d[:12], size) for c, r, d, size in receipt])
    print('slots used:', sorted(media._pages))

    # A new, independently verified release becomes active.
    east_v2 = bytes((b ^ 0x5A) for b in east_v1)
    item = root / 'east-v2.bin'
    item.write_bytes(east_v2)
    rel.publish('east', 'v2', item,
                {'builder': proof(keys['builder'], 'east', 'v2', sha(east_v2))})

    # The operator confirms the identities they expect to replace.
    expected = {
        'east': ('v2', sha(east_v2)),
        'west': ('v1', sha(west_v1)),
    }

    # Simulate another operator republishing west while rollback is reading
    # the media: the commit-boundary recheck detects it as stale_active.
    west_other = bytes((b ^ 0x1E) for b in west_v1)
    raced = {'done': False}

    class RacingMedia(PageMedia):
        def read(self, slot):
            page = super().read(slot)
            if not raced['done']:
                raced['done'] = True
                other = root / 'west-other.bin'
                other.write_bytes(west_other)
                Releases(db, dict(rel._policies)).publish(
                    'west', 'v1', other,
                    {'builder': proof(keys['builder'], 'west', 'v1',
                                      sha(west_other))})
            return page

    racing = RacingMedia(8)
    racing._pages = dict(media._pages)
    try:
        rel.restore_point('before-change', expected, racing)
    except RollbackDenied as denied:
        print('rollback refused:', denied.reason)
        assert denied.reason == 'stale_active'

    # Nothing was overwritten: east is still v2, west the independent bytes.
    assert rel.read('east') == ('v2', east_v2)
    assert rel.read('west') == ('v1', west_other)

    # Re-confirm the *current* active identities, then roll back in one shot.
    confirmed = {
        'east': ('v2', sha(east_v2)),
        'west': ('v1', sha(west_other)),
    }
    receipt = rel.restore_point('before-change', confirmed, media)
    print('restored:', [(c, r, d[:12], size) for c, r, d, size in receipt])
    assert rel.read('east') == ('v1', east_v1)
    assert rel.read('west') == ('v1', west_v1)
    # The point is not consumed and can be retried/reused.
    assert rel.drop_point('before-change') is True
    assert rel.drop_point('before-change') is False
    print('dropped; active catalog unchanged and readable')


if __name__ == '__main__':
    main()
