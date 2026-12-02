"""Minimal runnable example for offline recovery material.

Run:  python3 -B recovery_example.py

It builds a two-group (64 KiB) active artifact, captures a JSON-round-trippable
manifest and two 4 KiB parity pages per 8-page group, then corrupts two body
pages in one group and one in the other.  A cold-store reader returns corrupt
bytes for the first slot of the doubly damaged group (the repairer retries the
other slot), ``None`` for a missing page elsewhere, and is never called for the
intact group.  Repair restores the exact original bytes and a retry performs
zero cold reads.

Fixture keys are public synthetic keys; only the standard library is used.
"""
import hashlib
import json
import sqlite3
import tempfile
from pathlib import Path

from admission import Policy, Releases, proof

PAGE = 4096
GROUP = 8 * PAGE
CHANNEL = 'edge'
KEYS = {'builder': b'B' * 32, 'reviewer': b'R' * 32}


def sha(data):
    return hashlib.sha256(data).hexdigest()


def artifact(pages):
    return b''.join(
        bytes(((page_no * 131 + offset * 17 + 7) & 0xFF) for offset in range(PAGE))
        for page_no in range(pages))


def main():
    root = Path(tempfile.mkdtemp(prefix='recovery-example-'))
    db = root / 'catalog.db'
    data = artifact(16)  # 64 KiB, two complete 8-page groups
    path = root / 'release.bin'
    path.write_bytes(data)
    digest = sha(data)

    rel = Releases(db, {CHANNEL: Policy(KEYS, 2)})
    rel.publish(CHANNEL, 'v1', path,
                {name: proof(key, CHANNEL, 'v1', digest) for name, key in KEYS.items()})

    # Capture while the artifact is intact; the catalog is not modified.
    manifest, recovery_pages = rel.capture_recovery(CHANNEL)
    manifest = json.loads(json.dumps(manifest))  # safe to store as JSON
    saved = sum(len(page) for group in recovery_pages for page in group)
    print('captured', len(manifest['recovery_digests']), 'groups,',
          saved, 'stored recovery bytes')

    # Simulate silent body corruption.  A group has a two-fault budget: one
    # damaged body page plus one missing/corrupt cold page is still inside it.
    damaged = bytearray(data)
    for page_no in (1, 11):
        damaged[page_no * PAGE:PAGE * (page_no + 1)] = b'\x00' * PAGE
    conn = sqlite3.connect(db)
    conn.execute('UPDATE active SET contents=? WHERE channel=?', (bytes(damaged), CHANNEL))
    conn.commit()
    conn.close()

    calls = []

    def read_recovery(group, slot):
        """Return a 4 KiB cold page, or None when the page is missing.

        Return bytes of the wrong length or digest to report a corrupted page.
        """
        calls.append((group, slot))
        if (group, slot) == (0, 0):
            return b'\xff' * PAGE          # corrupted cold page: retry slot 1
        return recovery_pages[group][slot]

    repaired = Releases(db, {CHANNEL: Policy(KEYS, 1)})
    revision, repaired_digest = repaired.repair_active(manifest, read_recovery)
    print('repaired', revision, repaired_digest == digest)
    print('cold reads:', calls)            # [(0,0), (0,1), (1,0)]
    assert repaired.read(CHANNEL) == ('v1', data)

    calls.clear()
    repaired.repair_active(manifest, read_recovery)
    print('retry cold reads:', calls)      # [] -- artifact already intact
    assert calls == []

    # Re-capture whenever the active revision, bytes or endorsements change.
    manifest2, _pages = repaired.capture_recovery(CHANNEL)
    print('re-captured format:', manifest2['format'])
    print('example data kept at:', root)
    print('DONE')


if __name__ == '__main__':
    main()
