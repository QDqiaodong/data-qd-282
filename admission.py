"""Require multiple trusted attestations before distributing release bytes."""
from __future__ import annotations

import hashlib
import hmac
import json
import math
import os
import re
import shutil
import sqlite3
from collections import deque
from contextlib import closing
from itertools import combinations
from pathlib import Path


MAX_BYTES = 1 << 20
PAGE_SIZE = 4096
MAX_PAGES_PER_OFFER = 16
MAX_SIGNERS = 32
MAX_TEXT_BYTES = 128
MAX_BATCH_CHANNELS = 64
BATCH_WRITE_CHUNK = 64 * 1024
HEX64 = re.compile(r'^[0-9a-f]{64}$')


class AdmissionDenied(Exception):
    pass


class BatchDenied(AdmissionDenied):
    """A multi-channel batch could not be admitted as one consistent delivery.

    ``reason`` is one of:

    * ``missing_channel`` -- a requested channel has no instance Policy or no
      active artifact in the pinned read view; ``channel`` names the first
      failing channel in Python string order.
    * ``insufficient_signers`` -- the channel has fewer valid, in-trust
      candidates than its Policy threshold; ``channel`` is that channel.
    * ``shared_credential`` -- every channel alone meets its threshold but the
      thresholds cannot be filled with pairwise-distinct signing credentials
      (equal raw key bytes across channels count as one credential);
      ``channel`` is ``None``.
    """

    def __init__(self, reason, channel=None):
        super().__init__(reason)
        self.reason = reason
        self.channel = channel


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


# ---------------------------------------------------------------------------
# Batch assignment: lexicographically smallest allocation of threshold slots
# to distinct credentials (equal raw key bytes == one credential).
# ---------------------------------------------------------------------------

class _Dinic:
    """Small integer-capacity max-flow used by the batch feasibility oracle."""

    __slots__ = ('n', 'graph', 'level', 'ptr')

    def __init__(self, n):
        self.n = n
        self.graph = [[] for _ in range(n)]

    def add_edge(self, source, target, capacity):
        graph = self.graph
        forward = [target, capacity, len(graph[target])]
        backward = [source, 0, len(graph[source])]
        graph[source].append(forward)
        graph[target].append(backward)

    def _bfs(self, source, sink):
        self.level = [-1] * self.n
        self.level[source] = 0
        queue = deque([source])
        while queue:
            node = queue.popleft()
            for target, capacity, _rev in self.graph[node]:
                if capacity > 0 and self.level[target] < 0:
                    self.level[target] = self.level[node] + 1
                    queue.append(target)
        return self.level[sink] >= 0

    def _dfs(self, node, sink, pushed):
        if node == sink:
            return pushed
        graph = self.graph
        while self.ptr[node] < len(graph[node]):
            edge = graph[node][self.ptr[node]]
            target, capacity, rev = edge
            if capacity > 0 and self.level[target] == self.level[node] + 1:
                sent = self._dfs(target, sink, min(pushed, capacity))
                if sent:
                    edge[1] -= sent
                    graph[target][rev][1] += sent
                    return sent
            self.ptr[node] += 1
        return 0

    def max_flow(self, source, sink):
        total = 0
        infinity = 1 << 62
        while self._bfs(source, sink):
            self.ptr = [0] * self.n
            while True:
                pushed = self._dfs(source, sink, infinity)
                if pushed == 0:
                    break
                total += pushed
        return total


def _batch_feasible(groups):
    """Whether every ``(demand, credential_keys)`` group can fill its demand.

    Each credential (identified by raw key bytes) has global capacity one;
    groups sharing a key compete for that single slot.  Key lists already
    exclude credentials consumed by fixed earlier choices.
    """
    credential_index = {}
    total_demand = 0
    for demand, keys in groups:
        total_demand += demand
        for key in keys:
            if key not in credential_index:
                credential_index[key] = len(credential_index)

    group_count = len(groups)
    credential_count = len(credential_index)
    source = 0
    group_base = 1
    credential_base = group_base + group_count
    sink = credential_base + credential_count
    flow = _Dinic(sink + 1)

    for group_no, (demand, keys) in enumerate(groups):
        group_node = group_base + group_no
        flow.add_edge(source, group_node, demand)
        seen = set()
        for key in keys:
            cred_node = credential_base + credential_index[key]
            # A malformed group list could repeat a key; the credential has
            # capacity one anyway, but dedupe the parallel edges.
            if cred_node in seen:
                continue
            seen.add(cred_node)
            flow.add_edge(group_node, cred_node, 1)

    for cred_node_index in range(credential_count):
        flow.add_edge(credential_base + cred_node_index, sink, 1)

    return flow.max_flow(source, sink) == total_demand


def _suffix_feasible(plans, start, consumed):
    """Feasibility of filling channels ``plans[start:]`` after ``consumed``."""
    groups = []
    for plan in plans[start:]:
        keys = [plan['keys'][name] for name in plan['candidates']
                if plan['keys'][name] not in consumed]
        groups.append((plan['threshold'], keys))
    return _batch_feasible(groups)


# A channel with at most this many candidate t-subsets is solved by direct
# lexicographic subset enumeration backed by the suffix flow oracle.  Larger
# subset spaces use the polynomial element-wise greedy below.
_ENUMERATE_LIMIT = 64


def _lex_min_batch_assignment(plans):
    """Return the lex-min ``{channel: (signer names ascending)}`` allocation.

    ``plans`` is ordered by channel's Python string order; each plan carries
    ``threshold``, the sorted valid candidate ``candidates`` and
    ``keys`` mapping candidate name to its raw HMAC key bytes.  The objective
    is the tuple of per-channel sorted name tuples in channel order.  Each
    channel's lex-smallest feasible selection is fixed in turn; feasibility of
    the remaining suffix is decided by the bipartite credential flow.  Returns
    ``None`` when no complete allocation exists.
    """
    assignment = {}
    consumed = set()
    for index, plan in enumerate(plans):
        channel = plan['channel']
        threshold = plan['threshold']
        candidates = plan['candidates']
        keys_by_name = plan['keys']

        if math.comb(len(candidates), threshold) <= _ENUMERATE_LIMIT:
            # combinations over the sorted candidate list are emitted in
            # lexicographic order of the signer tuple.
            chosen = None
            for combo in combinations(candidates, threshold):
                combo_keys = [keys_by_name[name] for name in combo]
                if any(key in consumed for key in combo_keys):
                    continue
                trial_consumed = consumed.union(combo_keys)
                if _suffix_feasible(plans, index + 1, trial_consumed):
                    chosen = tuple(combo)
                    consumed.update(combo_keys)
                    break
            if chosen is None:
                return None
            assignment[channel] = chosen
            continue

        # Large subset space: decide the channel's sorted names one position at
        # a time, always taking the smallest name whose fixation still leaves
        # a feasible completion.  Trial count per channel is O(threshold *
        # candidates), independent of the combinatorial subset count.
        chosen = []
        for position in range(threshold):
            lower = chosen[-1] if chosen else None
            for name in candidates:
                if lower is not None and name <= lower:
                    continue
                key = keys_by_name[name]
                if key in consumed:
                    continue
                trial_consumed = consumed | {key}

                residual = []
                remaining_here = threshold - position - 1
                if remaining_here:
                    residual.append((
                        remaining_here,
                        [keys_by_name[other] for other in candidates
                         if other > name and keys_by_name[other] not in trial_consumed],
                    ))
                for later in plans[index + 1:]:
                    residual.append((
                        later['threshold'],
                        [later['keys'][other] for other in later['candidates']
                         if later['keys'][other] not in trial_consumed],
                    ))

                if _batch_feasible(residual):
                    chosen.append(name)
                    consumed.add(key)
                    break
            else:
                return None
        assignment[channel] = tuple(chosen)
    return assignment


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
    def _validate_batch_channels(channels):
        if isinstance(channels, (str, bytes)):
            raise ValueError('channels must be a sequence of channel name strings')
        try:
            names = list(channels)
        except TypeError as exc:
            raise ValueError('channels must be a sequence of channel name strings') from exc
        if not 1 <= len(names) <= MAX_BATCH_CHANNELS:
            raise ValueError(f'channels must contain 1 to {MAX_BATCH_CHANNELS} distinct names')
        normalized = []
        seen = set()
        for name in names:
            _check_text(name, 'channel')
            if name in seen:
                raise ValueError(f'duplicate channel name in batch: {name!r}')
            seen.add(name)
            normalized.append(name)
        return normalized

    def read_batch(self, channels, sink, *, work_dir):
        """Admit and deliver one consistent multi-channel batch.

        All channels' revision, bytes and endorsements are read from a single
        pinned SQLite read view.  Every candidate endorsement is verified
        against the actual view bytes with this instance's channel Policy and
        the original ``proof`` rule.  Each channel receives exactly its Policy
        threshold of assigned registered names, while one raw HMAC key
        credential may fill at most one slot in the whole batch; the chosen
        complete allocation is the lexicographically smallest one.

        The verified artifacts are streamed to ``sink.write`` in chunks of at
        most 64 KiB in sorted channel order; the pinned view is released before
        ``sink.commit`` so the receiver may run WAL recovery.  Planning
        failures raise ``BatchDenied`` before any sink call; once delivery
        starts, any failure triggers exactly one ``sink.abort()`` and the
        original exception propagates unchanged.  Returns the receipt tuple
        that is also passed to ``sink.commit``.
        """
        names = self._validate_batch_channels(channels)
        work_path = Path(work_dir)
        if not work_path.is_dir():
            raise ValueError('work_dir must be an existing directory')

        ordered = sorted(names)
        # autocommit mode with an explicit BEGIN gives one real read
        # transaction whose snapshot stays pinned for every channel read and
        # every delivery re-read; closing ends the view.  A small per-
        # connection cache keeps the 48 x 1 MiB batch's resident footprint
        # bounded even though each BLOB is streamed through in turn.
        view = sqlite3.connect(self.database, timeout=30, isolation_level=None)
        view.execute('PRAGMA cache_size=-1024')
        write_attempted = False
        commit_attempted = False
        try:
            view.execute('BEGIN')
            plans = []
            for channel in ordered:
                policy = self._policies.get(channel)
                if policy is None:
                    raise BatchDenied('missing_channel', channel)

                registered = policy._keys
                if (len(registered) > MAX_SIGNERS
                        or any(not isinstance(signer, str) or not signer
                               or len(signer.encode('utf-8')) > MAX_TEXT_BYTES
                               for signer in registered)):
                    raise ValueError(
                        'each batch Policy may register at most 32 signers, with '
                        'nonempty names of at most 128 UTF-8 bytes')

                current = self._current_identity(view, channel)
                if current is None:
                    raise BatchDenied('missing_channel', channel)
                revision, data, proofs_json = current
                size = len(data)
                if size > MAX_BYTES:
                    raise ValueError(f'artifact for channel {channel!r} exceeds {MAX_BYTES} bytes')

                try:
                    evidence = json.loads(proofs_json)
                except json.JSONDecodeError as exc:
                    raise ValueError(f'stored endorsements for channel {channel!r} are invalid JSON') from exc
                if (not isinstance(evidence, dict) or len(evidence) > MAX_SIGNERS
                        or any(not isinstance(signer, str) or not signer
                               or len(signer.encode('utf-8')) > MAX_TEXT_BYTES
                               for signer in evidence)):
                    raise ValueError(
                        'each active record may carry at most 32 endorsements with '
                        'nonempty signer names of at most 128 UTF-8 bytes')

                # Verify against the actual bytes of this view.  The rule is
                # exactly Policy.verify's proof check, but names are collected
                # so the global credential allocation can be solved.
                digest = hashlib.sha256(data).hexdigest()
                candidates = []
                for signer, tag in evidence.items():
                    key = registered.get(signer)
                    if key is None:
                        continue
                    if (isinstance(tag, str) and tag.isascii()
                            and hmac.compare_digest(
                                proof(key, channel, revision, digest), tag)):
                        candidates.append(signer)
                candidates.sort()

                threshold = policy._threshold
                if len(candidates) < threshold:
                    raise BatchDenied('insufficient_signers', channel)

                plans.append({
                    'channel': channel,
                    'revision': revision,
                    'digest': digest,
                    'size': size,
                    'threshold': threshold,
                    'candidates': candidates,
                    'keys': {signer: registered[signer] for signer in candidates},
                })

            assignment = _lex_min_batch_assignment(plans)
            if assignment is None:
                raise BatchDenied('shared_credential', None)

            receipt = tuple(
                (plan['channel'], plan['revision'], plan['digest'],
                 plan['size'], assignment[plan['channel']])
                for plan in plans
            )

            # Stream the same pinned-view bytes to the private receiving
            # transaction.  Each BLOB is at most 1 MiB; chunks stay <= 64 KiB
            # and no full batch is accumulated in this process.
            for plan in plans:
                channel = plan['channel']
                row = view.execute(
                    'SELECT contents FROM active WHERE channel=?', (channel,)
                ).fetchone()
                if row is None:
                    # The pinned snapshot cannot lose the row; this guards the
                    # contract if the catalog connection is ever reused.
                    raise BatchDenied('missing_channel', channel)
                data = row[0]
                if len(data) != plan['size']:
                    raise BatchDenied('missing_channel', channel)
                if not data:
                    # Empty artifacts produce no write segment.
                    continue
                for offset in range(0, len(data), BATCH_WRITE_CHUNK):
                    chunk = data[offset:offset + BATCH_WRITE_CHUNK]
                    write_attempted = True
                    sink.write(channel, offset, chunk)

            # The read view must be ended before commit: the receiver is
            # allowed to run WAL recycling from its own connection inside
            # commit and a pinned snapshot would make TRUNCATE return busy.
            view.close()
            view = None

            commit_attempted = True
            sink.commit(receipt)
            return receipt
        except BaseException:
            # Planning/validation failures happen before any sink interaction
            # and need no abort.  Once writes (or commit) started, the sink
            # holds private bytes that must be discarded exactly once.
            if write_attempted or commit_attempted:
                sink.abort()
            raise
        finally:
            if view is not None:
                try:
                    view.close()
                except sqlite3.Error:
                    pass
            # This entry stages no body in work_dir (bytes stream straight
            # from the pinned SQLite view to the sink), so the caller's
            # dedicated directory is left as it was supplied: empty.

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
