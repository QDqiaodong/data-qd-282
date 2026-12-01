"""Require multiple trusted attestations before distributing release bytes."""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import shutil
import sqlite3
from contextlib import closing
from pathlib import Path


MAX_BYTES = 1 << 20
PAGE_SIZE = 4096
MAX_PAGES_PER_OFFER = 16
MAX_SIGNERS = 32
MAX_TEXT_BYTES = 128
HEX64 = re.compile(r'^[0-9a-f]{64}$')


class AdmissionDenied(Exception):
    pass


class DeltaDenied(AdmissionDenied):
    """A delta transfer could not proceed.

    ``reason`` is one of ``transfer_conflict``, ``stale_base``,
    ``incomplete``, ``target_mismatch``, ``page_mismatch`` and
    ``source_error``.  Page-level failures additionally carry the
    offending ``page`` number.
    """

    def __init__(self, reason, page=None):
        super().__init__(reason)
        self.reason = reason
        self.page = page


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


def _utf8_bytes(value):
    return value.encode('utf-8')


def _check_text(value, field):
    if not isinstance(value, str) or not value or len(_utf8_bytes(value)) > MAX_TEXT_BYTES:
        raise ValueError(f'{field} must be a nonempty string of at most {MAX_TEXT_BYTES} UTF-8 bytes')
    return value


def _check_hex64(value, field):
    if not isinstance(value, str) or HEX64.fullmatch(value) is None:
        raise ValueError(f'{field} must be 64 lowercase hexadecimal characters')
    return value


def validate_offer(offer):
    """Validate an offer and return ``(offer_id, normalized, canonical_json)``.

    The offer identity covers every contract field; dictionary key order is
    irrelevant because the canonical encoding sorts object keys.
    """
    if not isinstance(offer, dict):
        raise ValueError('offer must be a dictionary')

    channel = _check_text(offer.get('channel'), 'channel')
    base_revision = _check_text(offer.get('base_revision'), 'base_revision')
    target_revision = _check_text(offer.get('target_revision'), 'target_revision')
    base_digest = _check_hex64(offer.get('base_digest'), 'base_digest')
    target_digest = _check_hex64(offer.get('target_digest'), 'target_digest')

    size = offer.get('size')
    # ``type is int`` deliberately rejects bool (bool is a subclass of int).
    if (type(size) is not int or size < PAGE_SIZE or size > MAX_BYTES
            or size % PAGE_SIZE != 0):
        raise ValueError('size must be an integer multiple of 4096 between 4096 and MAX_BYTES')

    pages = offer.get('pages')
    if not isinstance(pages, dict) or not 1 <= len(pages) <= MAX_PAGES_PER_OFFER:
        raise ValueError('pages must be a dictionary containing 1 to 16 changed pages')
    page_count = size // PAGE_SIZE
    normalized_pages = {}
    for page_no, page_digest in pages.items():
        if type(page_no) is not int or page_no < 0 or page_no >= page_count:
            raise ValueError('pages keys must be legal zero-based page numbers')
        normalized_pages[page_no] = _check_hex64(page_digest, f'pages[{page_no!r}]')

    attestations = offer.get('attestations')
    if not isinstance(attestations, dict) or len(attestations) > MAX_SIGNERS:
        raise ValueError('attestations must be a dictionary with at most 32 signers')
    normalized_attestations = {}
    for name, tag in attestations.items():
        _check_text(name, 'attestations signer name')
        normalized_attestations[name] = _check_hex64(tag, f'attestations[{name!r}]')

    normalized = {
        'channel': channel,
        'base_revision': base_revision,
        'target_revision': target_revision,
        'base_digest': base_digest,
        'target_digest': target_digest,
        'size': size,
        'pages': normalized_pages,
        'attestations': normalized_attestations,
    }
    canonical = json.dumps(normalized, sort_keys=True, separators=(',', ':'), ensure_ascii=False)
    offer_id = hashlib.sha256(canonical.encode('utf-8')).hexdigest()
    return offer_id, normalized, canonical


class Releases:
    def __init__(self, database, policies):
        self.database = Path(database)
        self._policies = dict(policies)
        with closing(self._connect()) as db, db:
            # WAL keeps the long-lived old read view undisturbed while delta
            # progress is written and the final swap is committed.
            db.execute('PRAGMA journal_mode=WAL')
            db.execute('CREATE TABLE IF NOT EXISTS active (channel TEXT PRIMARY KEY, '
                       'revision TEXT NOT NULL, contents BLOB NOT NULL, proofs TEXT NOT NULL)')
            # Small revision/endorsement metadata for delta-activated
            # channels.  Keeping it out of the row that carries the 1 MiB
            # BLOB lets the commit swap the same-length artifact bytes with a
            # sparse page update instead of rewriting the whole overflow
            # chain when the revision/evidence change.
            db.execute('CREATE TABLE IF NOT EXISTS active_meta (channel TEXT PRIMARY KEY, '
                       'revision TEXT NOT NULL, proofs TEXT NOT NULL)')
            db.execute('CREATE TABLE IF NOT EXISTS delta_offers ('
                       'channel TEXT PRIMARY KEY, offer_id TEXT NOT NULL, '
                       'offer_json TEXT NOT NULL, work_dir TEXT NOT NULL)')
            db.execute('CREATE TABLE IF NOT EXISTS delta_pages ('
                       'channel TEXT NOT NULL, offer_id TEXT NOT NULL, '
                       'page_no INTEGER NOT NULL, digest TEXT NOT NULL, '
                       'PRIMARY KEY (channel, offer_id, page_no))')

    def _connect(self, timeout=2):
        return sqlite3.connect(self.database, timeout=timeout)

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
        evidence_json = json.dumps(evidence)
        with closing(self._connect()) as db, db:
            db.execute('INSERT INTO active VALUES (?, ?, ?, ?) ON CONFLICT(channel) DO UPDATE '
                       'SET revision=excluded.revision, contents=excluded.contents, proofs=excluded.proofs',
                       (channel, revision, data, evidence_json))
            # Keep the routed metadata view consistent with an ordinary
            # publish, including a publish that replaces a delta target.
            db.execute('INSERT INTO active_meta (channel, revision, proofs) VALUES (?, ?, ?) '
                       'ON CONFLICT(channel) DO UPDATE SET revision=excluded.revision, '
                       'proofs=excluded.proofs',
                       (channel, revision, evidence_json))

    def read(self, channel):
        policy = self._policies[channel]
        with closing(self._connect()) as db:
            current = self._current_identity(db, channel)
        if current is None:
            raise KeyError(channel)
        revision, data, evidence = current
        policy.verify(channel, revision, data, json.loads(evidence))
        return revision, data

    @staticmethod
    def _current_identity(db, channel):
        """Return the active ``(revision, bytes, proofs_json)`` for a channel.

        Delta-activated channels carry their current revision and endorsements
        in ``active_meta`` while the bytes stay in ``active.contents``; rows
        published by the original catalog format have no meta row and are
        read straight from ``active``.
        """
        meta = db.execute(
            'SELECT revision, proofs FROM active_meta WHERE channel=?', (channel,)
        ).fetchone()
        if meta is not None:
            row = db.execute(
                'SELECT contents FROM active WHERE channel=?', (channel,)
            ).fetchone()
            if row is None:
                return None
            return meta[0], row[0], meta[1]
        row = db.execute(
            'SELECT revision, contents, proofs FROM active WHERE channel=?', (channel,)
        ).fetchone()
        if row is None:
            return None
        return row

    # ------------------------------------------------------------------
    # Delta transfer path
    # ------------------------------------------------------------------

    @staticmethod
    def _check_active_base(db, offer):
        current = Releases._current_identity(db, offer['channel'])
        if current is None:
            raise DeltaDenied('stale_base')
        revision, data, _proofs = current
        if (revision != offer['base_revision'] or len(data) != offer['size']
                or hashlib.sha256(data).hexdigest() != offer['base_digest']):
            raise DeltaDenied('stale_base')
        return data

    @staticmethod
    def _read_page(source, page_no):
        """Read exactly one 4 KiB page from a forward-only source.

        Short reads are accepted; an early EOF, an over-long read or any
        trailing byte is ``page_mismatch``; an ``OSError`` from the stream is
        ``source_error``.  The source is never rewound or closed here.
        """
        buffer = bytearray()
        try:
            while len(buffer) < PAGE_SIZE:
                chunk = source.read(PAGE_SIZE - len(buffer))
                if chunk is None:
                    chunk = b''
                if not isinstance(chunk, (bytes, bytearray, memoryview)):
                    raise DeltaDenied('page_mismatch', page=page_no)
                if len(chunk) == 0:
                    raise DeltaDenied('page_mismatch', page=page_no)
                buffer.extend(chunk)
                if len(buffer) > PAGE_SIZE:
                    raise DeltaDenied('page_mismatch', page=page_no)
            trailing = source.read(PAGE_SIZE)
            if trailing:
                raise DeltaDenied('page_mismatch', page=page_no)
        except DeltaDenied:
            raise
        except OSError as exc:
            raise DeltaDenied('source_error', page=page_no) from exc
        return bytes(buffer)

    @staticmethod
    def _stage_page(page_dir, page_no, page_bytes):
        """Persist a verified page in work_dir, durable across restarts."""
        page_dir.mkdir(parents=True, exist_ok=True)
        final_path = page_dir / f'{page_no}.page'
        tmp_path = page_dir / f'.{page_no}.{os.getpid()}.tmp'
        try:
            with open(tmp_path, 'wb') as handle:
                handle.write(page_bytes)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(tmp_path, final_path)
            dir_fd = os.open(page_dir, os.O_RDONLY)
            try:
                os.fsync(dir_fd)
            finally:
                os.close(dir_fd)
        finally:
            try:
                os.unlink(tmp_path)
            except FileNotFoundError:
                pass

    def _confirmed_pages(self, db, channel, offer_id):
        return {row[0] for row in db.execute(
            'SELECT page_no FROM delta_pages WHERE channel=? AND offer_id=?',
            (channel, offer_id))}

    def receive_delta(self, offer, pieces, *, work_dir, after_confirm=None):
        if after_confirm is not None and not callable(after_confirm):
            raise ValueError('after_confirm must be callable or None')
        offer_id, norm, _canonical = validate_offer(offer)
        work_path = Path(work_dir)
        if not work_path.is_dir():
            raise ValueError('work_dir must be an existing directory')

        try:
            piece_list = list(pieces)
        except TypeError as exc:
            raise ValueError('pieces must be an iterable of (page_number, source) pairs') from exc
        if len(piece_list) > MAX_PAGES_PER_OFFER:
            raise ValueError('at most 16 pieces may be supplied in one call')

        listed_pages = norm['pages']
        seen_pages = set()
        for item in piece_list:
            try:
                page_no, _source = item
            except (TypeError, ValueError) as exc:
                raise ValueError('each piece must be a (page_number, source) pair') from exc
            if type(page_no) is not int or page_no not in listed_pages:
                raise ValueError('piece page number must be a key of offer pages')
            if page_no in seen_pages:
                raise ValueError('duplicate page number within pieces')
            seen_pages.add(page_no)

        channel = norm['channel']
        with closing(self._connect(timeout=30)) as db, db:
            existing = db.execute(
                'SELECT offer_id FROM delta_offers WHERE channel=?', (channel,)
            ).fetchone()
            if existing is not None and existing[0] != offer_id:
                raise DeltaDenied('transfer_conflict')
            # Every call re-pins the offer to the active artifact's actual
            # revision, length and digest.
            self._check_active_base(db, norm)
            if existing is None:
                db.execute(
                    'INSERT INTO delta_offers (channel, offer_id, offer_json, work_dir) '
                    'VALUES (?, ?, ?, ?)',
                    (channel, offer_id, _canonical, str(work_path)))
            confirmed = self._confirmed_pages(db, channel, offer_id)

        page_dir = work_path / 'delta' / offer_id
        for page_no, source in piece_list:
            if page_no in confirmed:
                # Already durable: keep the confirmation and never touch the
                # caller's stream for this page.
                continue
            page_bytes = self._read_page(source, page_no)
            page_digest = hashlib.sha256(page_bytes).hexdigest()
            if page_digest != listed_pages[page_no]:
                raise DeltaDenied('page_mismatch', page=page_no)

            # Bytes are durable in work_dir first, then the confirmation row
            # is committed; only then is the test/observability callback run.
            self._stage_page(page_dir, page_no, page_bytes)
            with closing(self._connect(timeout=30)) as page_db, page_db:
                page_db.execute(
                    'INSERT OR IGNORE INTO delta_pages '
                    '(channel, offer_id, page_no, digest) VALUES (?, ?, ?, ?)',
                    (channel, offer_id, page_no, page_digest))
            confirmed.add(page_no)
            if after_confirm is not None:
                after_confirm(page_no)

        with closing(self._connect(timeout=30)) as db:
            rows = db.execute(
                'SELECT page_no FROM delta_pages WHERE channel=? AND offer_id=? ORDER BY page_no',
                (channel, offer_id)).fetchall()
        return tuple(row[0] for row in rows)

    def activate_delta(self, offer, *, work_dir, before_commit=None):
        if before_commit is not None and not callable(before_commit):
            raise ValueError('before_commit must be callable or None')
        offer_id, norm, _canonical = validate_offer(offer)
        work_path = Path(work_dir)
        if not work_path.is_dir():
            raise ValueError('work_dir must be an existing directory')

        channel = norm['channel']
        policy = self._policies[channel]
        page_dir = work_path / 'delta' / offer_id

        with closing(self._connect(timeout=30)) as db:
            pending = db.execute(
                'SELECT offer_id FROM delta_offers WHERE channel=?', (channel,)
            ).fetchone()
            if pending is not None and pending[0] != offer_id:
                raise DeltaDenied('transfer_conflict')

            current = self._current_identity(db, channel)
            if current is None:
                raise DeltaDenied('stale_base')
            active_revision, base_data, stored_proofs = current
            active_digest = hashlib.sha256(base_data).hexdigest()

            # Idempotent terminal state: re-verify the actual bytes and the
            # stored endorsements with THIS instance's policy.  No pending
            # progress is required and no earlier verification result is
            # reused.
            if (active_revision == norm['target_revision']
                    and active_digest == norm['target_digest']):
                policy.verify(channel, active_revision, base_data, json.loads(stored_proofs))
                return active_revision, active_digest

            if (active_revision != norm['base_revision'] or len(base_data) != norm['size']
                    or active_digest != norm['base_digest']):
                raise DeltaDenied('stale_base')

            if pending is None or pending[0] != offer_id:
                raise DeltaDenied('incomplete')
            confirmed = self._confirmed_pages(db, channel, offer_id)

        missing = sorted(set(norm['pages']) - confirmed)
        if missing:
            raise DeltaDenied('incomplete', page=missing[0])

        # Rebuild the complete target bytes from the active base plus the
        # verified change pages staged in work_dir.  Unlisted pages keep the
        # base bytes at the same offsets.
        target = bytearray(base_data)
        for page_no in sorted(norm['pages']):
            page_path = page_dir / f'{page_no}.page'
            try:
                page_bytes = page_path.read_bytes()
            except OSError as exc:
                raise DeltaDenied('incomplete', page=page_no) from exc
            if (len(page_bytes) != PAGE_SIZE
                    or hashlib.sha256(page_bytes).hexdigest() != norm['pages'][page_no]):
                raise DeltaDenied('incomplete', page=page_no)
            start = page_no * PAGE_SIZE
            target[start:start + PAGE_SIZE] = page_bytes
        target_bytes = bytes(target)
        target_digest = hashlib.sha256(target_bytes).hexdigest()
        if target_digest != norm['target_digest']:
            raise DeltaDenied('target_mismatch')

        # The current instance's policy decides the target endorsements; a
        # refusal leaves all progress and the active artifact untouched.
        policy.verify(channel, norm['target_revision'], target_bytes, norm['attestations'])

        evidence_json = json.dumps(norm['attestations'], sort_keys=True, separators=(',', ':'))
        commit_db = sqlite3.connect(self.database, timeout=30, isolation_level=None)
        try:
            commit_db.execute('BEGIN IMMEDIATE')
            # Re-confirm the base identity at the same commit boundary so an
            # independent publish between preparation and commit wins and is
            # never overwritten.
            current = self._current_identity(commit_db, channel)
            if current is None:
                raise DeltaDenied('stale_base')
            commit_revision, commit_base, _commit_proofs = current
            commit_digest = hashlib.sha256(commit_base).hexdigest()
            if (commit_revision != norm['base_revision'] or len(commit_base) != norm['size']
                    or commit_digest != norm['base_digest']):
                raise DeltaDenied('stale_base')

            # Same-length byte swap on the original catalog row.  Updating
            # only the BLOB keeps the record size fixed and lets SQLite write
            # just the pages covering the changed regions instead of a full
            # new overflow chain.  Revision and endorsements move to the
            # small metadata row in the same commit, so the swap is atomic
            # and ordinary read routes to the new identity afterwards.
            cursor = commit_db.execute(
                'UPDATE active SET contents=? WHERE channel=?',
                (target_bytes, channel))
            if cursor.rowcount != 1:
                raise DeltaDenied('stale_base')
            commit_db.execute(
                'INSERT INTO active_meta (channel, revision, proofs) VALUES (?, ?, ?) '
                'ON CONFLICT(channel) DO UPDATE SET revision=excluded.revision, '
                'proofs=excluded.proofs',
                (channel, norm['target_revision'], evidence_json))
            commit_db.execute(
                'DELETE FROM delta_pages WHERE channel=? AND offer_id=?',
                (channel, offer_id))
            commit_db.execute(
                'DELETE FROM delta_offers WHERE channel=? AND offer_id=?',
                (channel, offer_id))

            # The swap is staged but not committed: ordinary readers still
            # observe the previous committed artifact.  The callback may read
            # the old view, raise, or terminate the process.
            if before_commit is not None:
                before_commit()

            commit_db.commit()
        except BaseException:
            try:
                commit_db.rollback()
            except sqlite3.Error:
                pass
            raise
        finally:
            commit_db.close()

        # The target is now the active artifact and the pending progress is
        # consumed; remove the out-of-database staging bytes.
        shutil.rmtree(page_dir, ignore_errors=True)
        return norm['target_revision'], target_digest

    def discard_delta(self, offer, *, work_dir):
        offer_id, norm, _canonical = validate_offer(offer)
        work_path = Path(work_dir)
        if not work_path.is_dir():
            raise ValueError('work_dir must be an existing directory')
        channel = norm['channel']
        with closing(self._connect(timeout=30)) as db, db:
            row = db.execute(
                'SELECT offer_id FROM delta_offers WHERE channel=?', (channel,)
            ).fetchone()
            if row is None or row[0] != offer_id:
                return False
            db.execute('DELETE FROM delta_pages WHERE channel=? AND offer_id=?',
                       (channel, offer_id))
            db.execute('DELETE FROM delta_offers WHERE channel=? AND offer_id=?',
                       (channel, offer_id))
        shutil.rmtree(work_path / 'delta' / offer_id, ignore_errors=True)
        return True
