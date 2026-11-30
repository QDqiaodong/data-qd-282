import hashlib
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from admission import AdmissionDenied, Policy, Releases, proof
from demo import exercise


class ReleaseTests(unittest.TestCase):
    def test_writes_pinned_bytes_and_rechecks_current_policy(self):
        with TemporaryDirectory() as tmp:
            self.assertEqual(exercise(Path(tmp)), (('v1', b'approved bytes'), ['modified artifact', 'revoked signer']))

    def test_attestation_cannot_cross_revisions_or_channels(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            artifact = root / 'artifact'
            artifact.write_bytes(b'payload')
            key = b'A' * 32
            policy = Policy({'builder': key}, 1)
            releases = Releases(root / 'db', {'stable': policy, 'preview': policy})
            tag = proof(key, 'preview', 'v1', hashlib.sha256(b'payload').hexdigest())
            for channel, revision in (('stable', 'v1'), ('preview', 'v2')):
                with self.assertRaises(AdmissionDenied):
                    releases.publish(channel, revision, artifact, {'builder': tag})
                with self.assertRaises(KeyError):
                    releases.read(channel)
            releases.publish('preview', 'v1', artifact, {'builder': tag})
            self.assertEqual(releases.read('preview'), ('v1', b'payload'))
