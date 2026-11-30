import hashlib
from pathlib import Path
from tempfile import TemporaryDirectory

from admission import AdmissionDenied, Policy, Releases, proof


def exercise(root):
    # Deterministic public test keys, only for this synthetic fixture.
    keys = {'builder': b'B' * 32, 'reviewer': b'R' * 32, 'backup': b'Z' * 32}
    db, item = root / 'catalog.db', root / 'release.bin'
    data = b'approved bytes'
    item.write_bytes(data)
    digest = hashlib.sha256(data).hexdigest()
    evidence = {name: proof(keys[name], 'stable', 'v1', digest) for name in ('builder', 'reviewer')}
    serving = Releases(db, {'stable': Policy(keys, 2)})
    serving.publish('stable', 'v1', item, evidence)
    item.write_bytes(b'different bytes')
    blocked = []
    try:
        serving.publish('stable', 'v1', item, evidence)
    except AdmissionDenied:
        blocked.append('modified artifact')
    served = serving.read('stable')
    stricter = Releases(db, {'stable': Policy({'builder': keys['builder'], 'backup': keys['backup']}, 2)})
    try:
        stricter.read('stable')
    except AdmissionDenied:
        blocked.append('revoked signer')
    return served, blocked


if __name__ == '__main__':
    with TemporaryDirectory() as tmp:
        result = exercise(Path(tmp))
        assert result == (('v1', b'approved bytes'), ['modified artifact', 'revoked signer']), result
        print('served=%r denied=%r' % result)
