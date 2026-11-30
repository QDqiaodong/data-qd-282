"""Require multiple trusted attestations before distributing release bytes."""
import hashlib
import hmac
import json
import sqlite3
from contextlib import closing
from pathlib import Path


MAX_BYTES = 1 << 20


class AdmissionDenied(Exception):
    pass


def proof(key, channel, revision, digest):
    statement = json.dumps(['release-v1', channel, revision, digest], separators=(',', ':')).encode('ascii')
    return hmac.new(key, statement, hashlib.sha256).hexdigest()


class Policy:
    def __init__(self, keys, threshold):
        self._keys = dict(keys)
        if (type(threshold) is not int or not 1 <= threshold <= len(self._keys)
                or any(not name or not isinstance(key, bytes) or len(key) < 32
                       for name, key in self._keys.items())
                or len(set(self._keys.values())) != len(self._keys)):
            raise ValueError('threshold and distinct signer credentials required')
        self._threshold = threshold

    def verify(self, channel, revision, data, attestations):
        digest = hashlib.sha256(data).hexdigest()
        matched = 0
        for name, tag in attestations.items():
            key = self._keys.get(name)
            if key is not None and isinstance(tag, str) and tag.isascii():
                matched += hmac.compare_digest(proof(key, channel, revision, digest), tag)
        if matched < self._threshold:
            raise AdmissionDenied(f'{matched} valid signer(s), {self._threshold} required')


class Releases:
    def __init__(self, database, policies):
        self.database = Path(database)
        self._policies = dict(policies)
        with closing(self._connect()) as db, db:
            db.execute('CREATE TABLE IF NOT EXISTS active (channel TEXT PRIMARY KEY, '
                       'revision TEXT NOT NULL, contents BLOB NOT NULL, proofs TEXT NOT NULL)')

    def _connect(self):
        return sqlite3.connect(self.database, timeout=2)

    def publish(self, channel, revision, path, attestations):
        if not isinstance(revision, str) or not revision:
            raise ValueError('revision must be a nonempty string')
        policy = self._policies[channel]
        evidence = dict(attestations)
        if not all(isinstance(name, str) and isinstance(tag, str) for name, tag in evidence.items()):
            raise ValueError('attestations must map signer names to tags')
        with open(path, 'rb') as source:
            data = source.read(MAX_BYTES + 1)
        if len(data) > MAX_BYTES:
            raise AdmissionDenied('artifact exceeds byte limit')
        policy.verify(channel, revision, data, evidence)
        with closing(self._connect()) as db, db:
            db.execute('INSERT INTO active VALUES (?, ?, ?, ?) ON CONFLICT(channel) DO UPDATE '
                       'SET revision=excluded.revision, contents=excluded.contents, proofs=excluded.proofs',
                       (channel, revision, data, json.dumps(evidence)))

    def read(self, channel):
        policy = self._policies[channel]
        with closing(self._connect()) as db:
            row = db.execute('SELECT revision, contents, proofs FROM active WHERE channel=?', (channel,)).fetchone()
        if row is None:
            raise KeyError(channel)
        revision, data, evidence = row
        policy.verify(channel, revision, data, json.loads(evidence))
        return revision, data
