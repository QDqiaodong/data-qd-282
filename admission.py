"""Require multiple trusted attestations before distributing release bytes."""
from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import math
import os
import re
import shutil
import sqlite3
import tempfile
from itertools import product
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

# Quota rollback retention points.  A catalog holds at most this many points;
# each point covers 1..16 channels and every retained artifact is stored as
# whole 4 KiB pages on the caller's dedicated paged media (one media slot per
# page, never shared between points).
MAX_POINTS = 128
MAX_ROLLBACK_CHANNELS = 16

# Online recovery material.  A recovery group is exactly 8 body pages (32 KiB)
# and is protected by 2 parity pages; the resulting (10, 8) Reed-Solomon code
# over GF(256) recovers any two erased shares.  The capture entry only accepts
# whole groups, so every body page belongs to exactly one group.
RECOVERY_FORMAT = 'rs10x8-v1'
RECOVERY_GROUP_PAGES = 8
RECOVERY_GROUP_SIZE = PAGE_SIZE * RECOVERY_GROUP_PAGES
RECOVERY_MIN_PAGES = 2
RECOVERY_MAX_PAGES = 4
# Parity pages actually produced per group.  The cold-storage budget allows a
# group to be read at most twice, and the (10, 8) code repairs any two erasures
# from just the two parity pages; the inventory cap of 4 leaves room for the
# caller's own extra copies without widening the manifest shape.
RECOVERY_SLOTS = 2
RECOVERY_READ_LIMIT = 2
RECOVERY_MAX_ERRORS = 2


# Output image for the offline edge medium.  A slot is one whole 4 KiB page.
# Same-content logical pages are stored once; the descriptor routes profile
# paths into slots by page digest.
IMAGE_FORMAT = 'edge-image-v1'
IMAGE_SLOT_HINT = 4 * 1024
MAX_IMAGE_CHANNELS = 8
MAX_IMAGES_PROFILES = 2
MAX_IMAGE_ROOTS = 4
MAX_IMAGE_REQUIRES = 3
MAX_IMAGE_PROVIDERS = 4
MAX_IMAGE_FILES = 16
MAX_IMAGE_FILE_PAGES = 16
MAX_IMAGE_PAGES = 64
MAX_IMAGE_PATH_BYTES = 128
MAX_IMAGE_DESCRIPTOR_BYTES = 256 * 1024
IMAGE_READ_LIMIT = 2
IMAGE_PATH_SEGMENT = re.compile(r'^[A-Za-z0-9_.-]+$')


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


class RecoveryDenied(AdmissionDenied):
    """Offline recovery material could not be produced or applied.

    ``reason`` is one of:

    * ``missing_channel`` -- no instance Policy or no active artifact for the
      requested channel.
    * ``stale_release`` -- the active revision, length or complete endorsement
      map no longer matches the recovery manifest (also raised at commit time
      when the active bytes changed during the repair).
    * ``unrecoverable`` -- the damage exceeds the recovery guarantee, a cold
      page cannot be used, or the restored bytes do not match the artifact
      digest.
    * ``policy_rejected`` -- this instance's Policy refuses the active
      endorsements at capture time or the reconstructed candidate after a
      full restore.

    ``channel`` is the requested channel.
    """

    def __init__(self, reason, channel=None):
        super().__init__(reason)
        self.reason = reason
        self.channel = channel


class RollbackDenied(AdmissionDenied):
    """A retention point could not be created, dropped or restored.

    ``reason`` is one of:

    * ``missing_channel`` -- a requested channel has no instance Policy or no
      active artifact in the pinned read view (capture/restore), or the
      restore instance lacks a Policy for a point channel.
    * ``point_exists`` -- a point with that name already exists; same-name
      overwrites are never allowed.
    * ``no_capacity`` -- the 128-point catalog limit is reached or fewer free
      media slots remain than the new point needs (fragmented free slots are
      fine; existing points are kept).
    * ``missing_point`` -- the named retention point does not exist.
    * ``members_mismatch`` -- the restore ``expected`` channel set differs
      from the point's complete channel set.
    * ``stale_active`` -- the active revision or actual body digest of a
      pinned channel differs from the operator-confirmed ``expected``
      identity (raised before media access, or again at the commit boundary).
    * ``archive_mismatch`` -- a retained media page is missing, wrongly sized
      or fails its recorded per-page/full-body digest check.
    * ``policy_rejected`` -- this instance's channel Policy refuses the
      retained endorsements under the original ``proof`` rule.
    """

    def __init__(self, reason):
        super().__init__(reason)
        self.reason = reason


class ImageDenied(AdmissionDenied):
    """An offline image could not be assembled or read.

    ``reason`` is one of:

    * ``namespace_conflict`` -- no configuration has an available provider
      combination whose visible paths agree (equal content may share a path;
      different content or a file that is also another file's parent may not).
    * ``no_capacity`` -- a namespace assignment exists but even sharing every
      distinct page cannot fit the result in the requested number of slots.
    * ``profile_missing`` -- the mounted descriptor has no such configuration.
    * ``path_missing`` -- the named path is not visible in that configuration.
    * ``range_invalid`` -- a well-typed interval extends past the file's end.
    * ``image_mismatch`` -- a slot callback or the stored routing metadata
      could not produce bytes that match the descriptor's content digests.
    """

    def __init__(self, reason):
        super().__init__(reason)
        self.reason = reason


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


# ---------------------------------------------------------------------------
# Manifest validation and the (10, 8) GF(256) Reed-Solomon recovery code.
# ---------------------------------------------------------------------------

def _check_recovery_manifest(manifest):
    """Validate a recovery manifest and return its normalized copy.

    Only the documented fields are permitted.  Structural bindings (page and
    group counts, digest shapes, size range) are checked here so a tampered,
    truncated or foreign-format manifest is rejected before any cold read.
    """
    if not isinstance(manifest, dict):
        raise ValueError('manifest must be a dictionary')
    expected = {'format', 'channel', 'revision', 'size', 'digest',
                'attestations', 'data_digests', 'recovery_digests'}
    if set(manifest) != expected:
        raise ValueError('manifest must contain exactly the documented fields')

    fmt = _check_text(manifest['format'], 'format')
    if fmt != RECOVERY_FORMAT:
        raise ValueError(f'unsupported recovery format: {fmt!r}')

    channel = _check_text(manifest['channel'], 'channel')
    revision = _check_text(manifest['revision'], 'revision')
    size = manifest['size']
    if (type(size) is not int or size < RECOVERY_GROUP_SIZE or size > MAX_BYTES
            or size % RECOVERY_GROUP_SIZE != 0):
        raise ValueError(
            'size must be an integer multiple of 32768 between 32768 and MAX_BYTES')

    digest = _check_hex64(manifest['digest'], 'digest')

    attestations = manifest['attestations']
    if not isinstance(attestations, dict) or len(attestations) > MAX_SIGNERS:
        raise ValueError('attestations must be a dictionary with at most 32 signers')
    normalized_attestations = {}
    for name, tag in attestations.items():
        _check_text(name, 'attestations signer name')
        normalized_attestations[name] = _check_hex64(tag, f'attestations[{name!r}]')

    page_count = size // PAGE_SIZE
    group_count = size // RECOVERY_GROUP_SIZE

    data_digests = manifest['data_digests']
    if (not isinstance(data_digests, (list, tuple))
            or len(data_digests) != page_count):
        raise ValueError(f'data_digests must list exactly {page_count} page digests')
    normalized_data = [
        _check_hex64(item, f'data_digests[{index}]')
        for index, item in enumerate(data_digests)]

    recovery_digests = manifest['recovery_digests']
    if (not isinstance(recovery_digests, (list, tuple))
            or len(recovery_digests) != group_count):
        raise ValueError(f'recovery_digests must list exactly {group_count} groups')
    normalized_recovery = []
    for group_no, group in enumerate(recovery_digests):
        if (not isinstance(group, (list, tuple))
                or not RECOVERY_MIN_PAGES <= len(group) <= RECOVERY_MAX_PAGES):
            raise ValueError(
                f'recovery_digests[{group_no}] must list 2 to 4 slots')
        normalized_recovery.append([
            _check_hex64(item, f'recovery_digests[{group_no}][{slot}]')
            for slot, item in enumerate(group)])

    return {
        'format': fmt,
        'channel': channel,
        'revision': revision,
        'size': size,
        'digest': digest,
        'attestations': normalized_attestations,
        'data_digests': normalized_data,
        'recovery_digests': normalized_recovery,
    }


# GF(256) with x^8+x^4+x^3+x^2+1 (0x11d); 2 is primitive, so the exponent
# table covers all 255 non-zero elements and 2^j for j in 0..9 is distinct.
_GF_POLY = 0x11D
_GF_EXP = [0] * 512
_GF_LOG = [0] * 256
_gf_x = 1
for _gf_i in range(255):
    _GF_EXP[_gf_i] = _gf_x
    _GF_LOG[_gf_x] = _gf_i
    _gf_x <<= 1
    if _gf_x & 0x100:
        _gf_x ^= _GF_POLY
for _gf_i in range(255, 512):
    _GF_EXP[_gf_i] = _GF_EXP[_gf_i - 255]
del _gf_x, _gf_i


def _gf_mul(a, b):
    if a == 0 or b == 0:
        return 0
    return _GF_EXP[_GF_LOG[a] + _GF_LOG[b]]


def _gf_inv(a):
    return _GF_EXP[255 - _GF_LOG[a]]


# Multiplication tables let the hot page loops scale a whole 4 KiB page with
# ``bytes.translate`` (C speed) and XOR the result as one integer.
_GF_MUL_TABLES = [
    bytes(256) if factor == 0 else bytes(
        _GF_EXP[_GF_LOG[factor] + _GF_LOG[value]] if value else 0
        for value in range(256))
    for factor in range(256)
]


def _gf_scale_int(value, factor):
    if factor == 0:
        return 0
    if factor == 1:
        return value
    scaled = value.to_bytes(PAGE_SIZE, 'little').translate(_GF_MUL_TABLES[factor])
    return int.from_bytes(scaled, 'little')


# Cauchy matrix for an (n=10, k=8) systematic code: rows 0..7 are the identity
# and rows 8..9 are 1/(x_s + y_j) with x_s = 2^s and y_j = 2^j.  Distinct x
# and y sets with no x_s == y_j keep every 8x8 square submatrix invertible, so
# any two erased shares are recoverable.
_RECOVERY_COEFFS = []
for _row in range(RECOVERY_GROUP_PAGES + RECOVERY_MAX_PAGES):
    if _row < RECOVERY_GROUP_PAGES:
        _coeffs = [0] * RECOVERY_GROUP_PAGES
        _coeffs[_row] = 1
    else:
        _x = _GF_EXP[_row]
        _coeffs = [
            _gf_inv(_x ^ _GF_EXP[column])
            for column in range(RECOVERY_GROUP_PAGES)]
    _RECOVERY_COEFFS.append(_coeffs)
del _row, _coeffs, _x


def _recovery_encode(chunk):
    """Return the two parity pages for one 32 KiB body group."""
    if len(chunk) != RECOVERY_GROUP_SIZE:
        raise ValueError('recovery group must be a full 32 KiB')
    columns = [int.from_bytes(chunk[offset:offset + PAGE_SIZE], 'little')
               for offset in range(0, RECOVERY_GROUP_SIZE, PAGE_SIZE)]
    shares = []
    for row in range(RECOVERY_GROUP_PAGES, RECOVERY_GROUP_PAGES + RECOVERY_SLOTS):
        coeffs = _RECOVERY_COEFFS[row]
        parity = 0
        for column, column_int in enumerate(columns):
            parity ^= _gf_scale_int(column_int, coeffs[column])
        shares.append(parity.to_bytes(PAGE_SIZE, 'little'))
    return shares


def _recovery_solve(surviving):
    """Recover the eight body pages from at most two missing shares.

    ``surviving`` maps share index (0..7 body pages, 8..9 parity) to a 4 KiB
    ``bytes`` value.  Returns the recovered 8-tuple of body pages, or ``None``
    when fewer than eight usable shares remain or the matrix is singular.
    """
    if len(surviving) < RECOVERY_GROUP_PAGES:
        return None
    rows = sorted(surviving)[:RECOVERY_GROUP_PAGES]
    # All eight body pages are the unknowns; each surviving share contributes
    # one linear equation (identity row for a body share, Cauchy row for a
    # parity share).  There is nothing to subtract: a surviving body share is
    # exactly one of the unknowns, and the selected 8x8 matrix is invertible
    # for every erasure pair.
    matrix = [[_RECOVERY_COEFFS[row][column] for column in range(RECOVERY_GROUP_PAGES)]
              for row in rows]
    rhs = [int.from_bytes(surviving[row], 'little') for row in rows]
    # Gauss-Jordan elimination over GF(256); the byte RHS follows each row
    # operation as a big integer XOR of scaled pages.
    for pivot in range(RECOVERY_GROUP_PAGES):
        pivot_row = next((r for r in range(pivot, RECOVERY_GROUP_PAGES)
                          if matrix[r][pivot]), None)
        if pivot_row is None:
            return None
        if pivot_row != pivot:
            matrix[pivot], matrix[pivot_row] = matrix[pivot_row], matrix[pivot]
            rhs[pivot], rhs[pivot_row] = rhs[pivot_row], rhs[pivot]
        inverse = _gf_inv(matrix[pivot][pivot])
        if inverse != 1:
            matrix[pivot] = [_gf_mul(value, inverse) for value in matrix[pivot]]
            rhs[pivot] = _gf_scale_int(rhs[pivot], inverse)
        for other in range(RECOVERY_GROUP_PAGES):
            if other == pivot:
                continue
            factor = matrix[other][pivot]
            if factor == 0:
                continue
            matrix[other] = [
                matrix[other][column] ^ _gf_mul(factor, matrix[pivot][column])
                for column in range(RECOVERY_GROUP_PAGES)]
            rhs[other] ^= _gf_scale_int(rhs[pivot], factor)
    return [value.to_bytes(PAGE_SIZE, 'little') for value in rhs]


# ---------------------------------------------------------------------------
# Offline images: component bodies, dependency resolution and slot packing.
# ---------------------------------------------------------------------------

def _image_path(value, field):
    if not isinstance(value, str) or not value:
        raise ValueError(f'{field} must be a relative POSIX path')
    if len(value.encode('utf-8')) > MAX_IMAGE_PATH_BYTES:
        raise ValueError(f'{field} is longer than {MAX_IMAGE_PATH_BYTES} UTF-8 bytes')
    for part in value.split('/'):
        if not part or part in ('.', '..') or IMAGE_PATH_SEGMENT.fullmatch(part) is None:
            raise ValueError(f'{field} must use plain path segments')
    return value


def _image_bytes_pages(blob):
    return [blob[start:start + PAGE_SIZE] for start in range(0, len(blob), PAGE_SIZE)]


def _parse_component(channel, raw):
    """Validate one channel's signed JSON body and return normalized content."""
    try:
        text = raw.decode('utf-8')
    except UnicodeDecodeError as exc:
        raise ValueError(f'component {channel!r} body is not UTF-8') from exc

    def reject_duplicates(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError(f'component {channel!r} repeats JSON field {key!r}')
            result[key] = value
        return result

    try:
        document = json.loads(text, object_pairs_hook=reject_duplicates)
    except json.JSONDecodeError as exc:
        raise ValueError(f'component {channel!r} body is not valid JSON') from exc
    except ValueError:
        raise
    if not isinstance(document, dict) or set(document) != {'requires', 'files'}:
        raise ValueError(f'component {channel!r} must contain exactly requires and files')

    requires_raw = document['requires']
    if not isinstance(requires_raw, list) or len(requires_raw) > MAX_IMAGE_REQUIRES:
        raise ValueError(f'component {channel!r} requires must list at most 3 groups')
    requires = []
    for group_no, group in enumerate(requires_raw):
        if not isinstance(group, list) or not 1 <= len(group) <= MAX_IMAGE_PROVIDERS:
            raise ValueError(
                f'component {channel!r} requires[{group_no}] must list 1 to 4 providers')
        seen = set()
        providers = []
        for item in group:
            name = _check_text(item, f'requires[{group_no}] provider')
            if name in seen:
                raise ValueError(f'component {channel!r} repeats a provider name')
            seen.add(name)
            providers.append(name)
        requires.append(providers)

    files_raw = document['files']
    if not isinstance(files_raw, dict) or len(files_raw) > MAX_IMAGE_FILES:
        raise ValueError(f'component {channel!r} files must have at most 16 entries')
    files = {}
    page_count = 0
    for path, encoded in files_raw.items():
        _image_path(path, f'component {channel!r} file path')
        if not isinstance(encoded, str):
            raise ValueError(f'component {channel!r} file {path!r} must be Base64 text')
        try:
            blob = base64.b64decode(encoded.encode('ascii'), validate=True)
        except (binascii.Error, UnicodeEncodeError) as exc:
            raise ValueError(
                f'component {channel!r} file {path!r} is not standard Base64') from exc
        if base64.b64encode(blob).decode('ascii') != encoded:
            raise ValueError(f'component {channel!r} file {path!r} is not standard Base64')
        if (not 1 <= len(blob) // PAGE_SIZE <= MAX_IMAGE_FILE_PAGES
                or len(blob) % PAGE_SIZE):
            raise ValueError(
                f'component {channel!r} file {path!r} must decode to 1 to '
                f'{MAX_IMAGE_FILE_PAGES} whole {PAGE_SIZE}-byte pages')
        pages = _image_bytes_pages(blob)
        page_count += len(pages)
        if page_count > MAX_IMAGE_PAGES:
            raise ValueError(f'component {channel!r} decodes to more than 64 pages')
        files[path] = (len(blob), tuple(pages))
    return {'requires': requires, 'files': files}


def _image_namespace(selection, components):
    """Return ``(files, None)`` or ``(None, reason)`` for one selection.

    ``files`` maps each visible path to ``(size, pages)``.  Equal content at a
    path is shared; different content, or a file that is also another file's
    parent directory, makes the selection unusable.
    """
    files = {}
    for channel in selection:
        for path, record in components[channel]['files'].items():
            current = files.get(path)
            if current is None:
                files[path] = record
            elif current != record:
                return None, 'content'
    for path in files:
        parts = path.split('/')
        for end in range(1, len(parts)):
            if '/'.join(parts[:end]) in files:
                return None, 'parent'
    return files, None


def _image_selections(roots, components):
    """Every closed dependency selection rooted at ``roots``, in discovery order.

    Each selected component's every dependency group must contain at least
    one selected provider; groups and their declared providers are expanded
    in the order the component body lists them, so a provider the author
    lists first is tried first.  Expansions are explored depth-first over
    sets, so shared dependencies and one provider filling several demands
    collapse naturally.  A group naming only non-candidate channels can
    never close and yields nothing.
    """
    if any(root not in components for root in roots):
        return []
    closed = []
    seen = set()

    def walk(selected):
        if selected in seen:
            return
        seen.add(selected)
        for channel in sorted(selected):
            for group in components[channel]['requires']:
                if any(provider in selected for provider in group):
                    continue
                for provider in group:
                    if provider not in components:
                        continue
                    walk(selected | frozenset((provider,)))
                return
        closed.append(tuple(sorted(selected)))

    walk(frozenset(roots))
    return closed


def _image_pack(files_by_profile, slots):
    """Map each distinct visible page digest to a physical slot.

    Returns ``(slot_for_digest, slot_pages)`` or ``None`` when the profiles
    expose more distinct pages than ``slots``.  Identical page content shares
    one slot regardless of file, component or profile.  Slot order is sorted
    by digest so the layout is deterministic and independent of input order.
    """
    pages_by_digest = {}
    for files in files_by_profile.values():
        for _size, pages in files.values():
            for page in pages:
                pages_by_digest.setdefault(hashlib.sha256(page).hexdigest(), page)
    if len(pages_by_digest) > slots:
        return None
    ordered = sorted(pages_by_digest)
    return ({digest: slot for slot, digest in enumerate(ordered)},
            [pages_by_digest[digest] for digest in ordered])


def _image_descriptor(files_by_profile, selections, slot_for_digest, image_size):
    """Build the trusted, JSON-round-trippable descriptor.

    ``index.routes`` maps each profile's visible path to one entry per
    logical page: the physical slot plus that logical page's SHA-256.  The
    per-page digest lets a mount verify exactly the pages it read (at most
    two) without needing the whole file.  File bodies and any reversible
    encoding stay in the image slots; the descriptor carries only sizes,
    digests and slot numbers.
    """
    profiles = {}
    routes = {}
    for name in sorted(files_by_profile):
        files = files_by_profile[name]
        visible = {}
        page_routes = {}
        for path in sorted(files):
            size, pages = files[path]
            visible[path] = [size, hashlib.sha256(b''.join(pages)).hexdigest()]
            page_routes[path] = [
                [slot_for_digest[hashlib.sha256(page).hexdigest()],
                 hashlib.sha256(page).hexdigest()]
                for page in pages]
        profiles[name] = {'channels': list(selections[name]), 'files': visible}
        routes[name] = page_routes
    return {
        'format': IMAGE_FORMAT,
        'image_size': image_size,
        'profiles': profiles,
        'index': {'routes': routes},
    }


def _image_check_descriptor(descriptor):
    """Validate a round-tripped descriptor and return routing views.

    Returns ``(views, image_size)`` where ``views`` maps a profile name to
    ``{path: (size, full_digest, [(slot, page_digest), ...])}``.  Malformed
    structure raises ``ValueError``.
    """
    if not isinstance(descriptor, dict):
        raise ValueError('descriptor must be a dictionary')
    if set(descriptor) != {'format', 'image_size', 'profiles', 'index'}:
        raise ValueError(
            'descriptor must contain exactly format, image_size, profiles and index')
    fmt = descriptor['format']
    if not isinstance(fmt, str) or not fmt or len(fmt.encode('utf-8')) > 32:
        raise ValueError(
            'descriptor format must be a nonempty string of at most 32 UTF-8 bytes')
    if fmt != IMAGE_FORMAT:
        raise ValueError(f'unsupported descriptor format {fmt!r}')
    image_size = descriptor['image_size']
    if type(image_size) is not int or image_size < 0 or image_size % PAGE_SIZE != 0:
        raise ValueError('descriptor image_size must be a nonnegative multiple of 4096')
    slot_count = image_size // PAGE_SIZE

    profiles_raw = descriptor['profiles']
    if (not isinstance(profiles_raw, dict)
            or not 1 <= len(profiles_raw) <= MAX_IMAGES_PROFILES):
        raise ValueError('descriptor must carry 1 to 2 profiles')
    index_raw = descriptor['index']
    if not isinstance(index_raw, dict) or set(index_raw) != {'routes'}:
        raise ValueError('descriptor index must contain exactly routes')
    routes_raw = index_raw['routes']
    if not isinstance(routes_raw, dict) or set(routes_raw) != set(profiles_raw):
        raise ValueError('descriptor index routes must match the profile set')

    views = {}
    for profile_name, entry in profiles_raw.items():
        _check_text(profile_name, 'profile name')
        if not isinstance(entry, dict) or set(entry) != {'channels', 'files'}:
            raise ValueError('each profile must contain exactly channels and files')
        channels = entry['channels']
        if (not isinstance(channels, list) or not channels
                or len(channels) > MAX_IMAGE_CHANNELS
                or any(not isinstance(name, str) for name in channels)
                or channels != sorted(set(channels))):
            raise ValueError('profile channels must be a sorted distinct nonempty list')
        for name in channels:
            _check_text(name, 'profile channel')
        files = entry['files']
        if not isinstance(files, dict):
            raise ValueError('profile files must be a dictionary')
        routes = routes_raw[profile_name]
        if not isinstance(routes, dict) or set(routes) != set(files):
            raise ValueError('profile routes must match the visible file set')
        routed = {}
        for path, record in files.items():
            _image_path(path, 'descriptor file path')
            if (not isinstance(record, list) or len(record) != 2
                    or type(record[0]) is not int or record[0] <= 0):
                raise ValueError('descriptor file entries must be [size, digest]')
            size, digest = record
            _check_hex64(digest, 'descriptor file digest')
            page_routes = routes[path]
            pages = (size + PAGE_SIZE - 1) // PAGE_SIZE
            if not isinstance(page_routes, list) or len(page_routes) != pages:
                raise ValueError('descriptor routes must cover every file page')
            normalized = []
            for item in page_routes:
                if (not isinstance(item, list) or len(item) != 2
                        or type(item[0]) is not int
                        or not 0 <= item[0] < slot_count):
                    raise ValueError('descriptor route is outside image_size')
                _check_hex64(item[1], 'descriptor page digest')
                normalized.append((item[0], item[1]))
            routed[path] = (size, digest, normalized)
        for path in routed:
            parts = path.split('/')
            for end in range(1, len(parts)):
                if '/'.join(parts[:end]) in routed:
                    raise ValueError('descriptor file is also another file parent')
        views[profile_name] = routed

    try:
        encoded = json.dumps(descriptor, ensure_ascii=False).encode('utf-8')
    except (TypeError, ValueError) as exc:
        raise ValueError('descriptor is not JSON serializable') from exc
    if len(encoded) > MAX_IMAGE_DESCRIPTOR_BYTES:
        raise ValueError('descriptor exceeds the 256 KiB limit')
    return views, image_size


class MountedImage:
    """Read one profile's files from an offline image through a slot callback.

    Construction touches neither medium nor directory.  ``read_slot(slot)``
    returns exactly the 4096 bytes of one slot (slot zero is the first slot
    of the image).  Every returned interval is checked against the
    descriptor before any byte is released, and a legal interval uses at
    most two slot reads.
    """

    def __init__(self, descriptor, read_slot):
        if not callable(read_slot):
            raise ValueError('read_slot must be callable')
        self._views, self._image_size = _image_check_descriptor(descriptor)
        self._read_slot = read_slot

    def _page(self, slot, digest):
        page = self._read_slot(slot)
        if not isinstance(page, (bytes, bytearray, memoryview)) or len(page) != PAGE_SIZE:
            raise ImageDenied('image_mismatch')
        page = bytes(page)
        if hashlib.sha256(page).hexdigest() != digest:
            raise ImageDenied('image_mismatch')
        return page

    def read(self, profile, path, offset, size):
        if not isinstance(profile, str) or not isinstance(path, str):
            raise ValueError('profile and path must be strings')
        if (type(offset) is not int or type(size) is not int
                or offset < 0 or not 1 <= size <= PAGE_SIZE):
            raise ValueError(
                'offset must be a nonnegative integer and size an integer from 1 to 4096')
        files = self._views.get(profile)
        if files is None:
            raise ImageDenied('profile_missing')
        routed = files.get(path)
        if routed is None:
            raise ImageDenied('path_missing')
        length, _digest, page_routes = routed
        if offset > length or size > length - offset:
            raise ImageDenied('range_invalid')

        first = offset // PAGE_SIZE
        last = (offset + size - 1) // PAGE_SIZE
        # A size of at most 4096 covers at most two logical pages.
        window = bytearray()
        for page_no in range(first, last + 1):
            slot, page_digest = page_routes[page_no]
            window.extend(self._page(slot, page_digest))
        start = offset - first * PAGE_SIZE
        return bytes(window[start:start + size])


def _image_page_set(files):
    """The set of distinct page digests a namespace exposes."""
    return frozenset(hashlib.sha256(page).hexdigest()
                     for _size, pages in files.values() for page in pages)


def _prune_image_options(options):
    """Drop selections whose page set strictly contains another's.

    ``options`` is a list of ``(selection, page_set, files)``.  A superset
    selection can never pack when its subset cannot, and choosing a subset is
    always at least as informative, so supersets are never useful.  Equal
    page sets keep only the first (deterministic) selection.
    """
    pruned = []
    seen = set()
    for option in options:
        pages = option[1]
        if pages in seen:
            continue
        seen.add(pages)
        if any(other_pages < pages for _sel, other_pages, _files in options):
            continue
        pruned.append(option)
    return pruned


class _ImageSink:
    """In-memory batch sink used only to collect the verified candidates.

    ``read_batch`` already verified every channel's bytes against its Policy
    in one pinned view; this sink merely remembers the segments it receives
    until the batch commits.
    """

    def __init__(self):
        self.bodies = {}
        self._buffers = {}

    def write(self, channel, offset, data):
        buffer = self._buffers.setdefault(channel, bytearray())
        if offset != len(buffer):
            raise ValueError(f'non-contiguous segment for channel {channel!r}')
        buffer.extend(data)

    def commit(self, receipt):
        bodies = {channel: bytes(buffer) for channel, buffer in self._buffers.items()}
        for channel, _revision, _digest, _size, _signers in receipt:
            bodies.setdefault(channel, b'')
        self.bodies = bodies

    def abort(self):
        self._buffers.clear()
        self.bodies.clear()


def _image_combinations(options):
    """Yield every ``{profile: (selection, files)}`` choice combination.

    Profiles are visited in sorted name order and each profile's choices in
    selection order, so the first yielding combination is deterministic.
    """
    profiles = sorted(options)
    if not profiles:
        yield {}
        return
    for combo in product(*(options[profile] for profile in profiles)):
        yield dict(zip(profiles, combo))


def _write_image(out_path, slot_pages, slots):
    """Write the packed image beside ``out_path`` and atomically publish it.

    The target name stays absent until the entire image is written and
    fsynced; on any file error the temporary file is removed and the original
    exception propagates.  The image is a whole number of 4 KiB slots.
    """
    if len(slot_pages) > slots:
        raise ImageDenied('no_capacity')
    parent = out_path.parent
    handle, temp_name = tempfile.mkstemp(prefix=f'.{out_path.name}.', suffix='.tmp', dir=parent)
    try:
        with os.fdopen(handle, 'wb') as stream:
            for page in slot_pages:
                if len(page) != PAGE_SIZE:
                    raise ValueError('slot payload must be exactly 4096 bytes')
                stream.write(page)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temp_name, out_path)
        temp_name = None
        dir_fd = os.open(parent, os.O_RDONLY)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
    finally:
        if temp_name is not None:
            try:
                os.unlink(temp_name)
            except FileNotFoundError:
                pass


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
            # Quota rollback retention points.  Only metadata lives here: the
            # retained body pages are stored exclusively on the caller's
            # dedicated paged media, one whole 4 KiB page per media slot.
            # ``retain_pages`` is the authoritative slot allocation: every
            # slot it names belongs to a committed point, so every other
            # media slot is free (including slots a crashed capture reached
            # before its metadata transaction committed).
            db.execute('CREATE TABLE IF NOT EXISTS retain_points ('
                       'point TEXT PRIMARY KEY)')
            db.execute('CREATE TABLE IF NOT EXISTS retain_channels ('
                       'point TEXT NOT NULL, channel TEXT NOT NULL, '
                       'ordinal INTEGER NOT NULL, revision TEXT NOT NULL, '
                       'digest TEXT NOT NULL, size INTEGER NOT NULL, '
                       'proofs TEXT NOT NULL, '
                       'PRIMARY KEY (point, channel))')
            db.execute('CREATE TABLE IF NOT EXISTS retain_pages ('
                       'point TEXT NOT NULL, channel TEXT NOT NULL, '
                       'page_no INTEGER NOT NULL, slot INTEGER NOT NULL, '
                       'digest TEXT NOT NULL, '
                       'PRIMARY KEY (point, channel, page_no))')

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

    # ------------------------------------------------------------------
    # Quota rollback retention points on dedicated paged media
    # ------------------------------------------------------------------

    @staticmethod
    def _validate_point_channels(channels):
        if isinstance(channels, (str, bytes)):
            raise ValueError('channels must be a sequence of channel name strings')
        try:
            names = list(channels)
        except TypeError as exc:
            raise ValueError('channels must be a sequence of channel name strings') from exc
        if not 1 <= len(names) <= MAX_ROLLBACK_CHANNELS:
            raise ValueError(
                f'channels must contain 1 to {MAX_ROLLBACK_CHANNELS} distinct names')
        normalized = []
        seen = set()
        for name in names:
            _check_text(name, 'channel')
            if name in seen:
                raise ValueError(f'duplicate channel name: {name!r}')
            seen.add(name)
            normalized.append(name)
        return normalized

    @staticmethod
    def _validate_expected(expected):
        if not isinstance(expected, dict) or not 1 <= len(expected) <= MAX_ROLLBACK_CHANNELS:
            raise ValueError(
                f'expected must map 1 to {MAX_ROLLBACK_CHANNELS} channels to '
                '(revision, digest) pairs')
        normalized = {}
        seen = set()
        for channel, identity in expected.items():
            _check_text(channel, 'channel')
            if channel in seen:
                raise ValueError(f'duplicate channel in expected: {channel!r}')
            seen.add(channel)
            if (not isinstance(identity, tuple) or len(identity) != 2):
                raise ValueError(
                    f'expected[{channel!r}] must be a (revision, digest) tuple')
            revision, digest = identity
            if not isinstance(revision, str) or not revision:
                raise ValueError('expected revision must be a nonempty string')
            _check_hex64(digest, 'expected digest')
            normalized[channel] = (revision, digest)
        return normalized

    @staticmethod
    def _check_media(media):
        slots = getattr(media, 'slots', None)
        if (type(slots) is not int or not 8 <= slots <= 4096
                or not callable(getattr(media, 'read', None))
                or not callable(getattr(media, 'write', None))):
            raise ValueError(
                'media must expose integer slots (8..4096), read(slot) and write(slot, data)')
        return slots

    @staticmethod
    def _load_retained_evidence(proofs_json, channel):
        try:
            evidence = json.loads(proofs_json)
        except (TypeError, json.JSONDecodeError) as exc:
            raise ValueError(
                f'stored endorsements for channel {channel!r} are invalid JSON') from exc
        if not isinstance(evidence, dict) or len(evidence) > MAX_SIGNERS:
            raise ValueError(
                f'channel {channel!r} may carry at most {MAX_SIGNERS} endorsements')
        normalized = {}
        for name, tag in evidence.items():
            _check_text(name, 'attestations signer name')
            _check_hex64(tag, f'attestations[{name!r}]')
            normalized[name] = tag
        return normalized

    def retain_point(self, point, channels, media):
        """Capture a rollback retention point for ``channels`` on ``media``.

        Every channel's revision, actual body and endorsements come from one
        pinned SQLite read view and are verified with this instance's channel
        ``Policy`` before anything is written.  Each body page is persisted
        with exactly one durable whole-slot ``media.write``; metadata is
        committed to SQLite only after every page write returned, so an
        interrupted capture leaves no visible point and consumes no capacity
        on reopen (its orphaned media slots are simply treated as free).
        Returns the sorted receipt tuple
        ``((channel, revision, digest, size), ...)``.
        """
        _check_text(point, 'point')
        names = self._validate_point_channels(channels)
        ordered = sorted(names)
        slot_count = self._check_media(media)

        view = sqlite3.connect(self.database, timeout=30, isolation_level=None)
        captured = []
        try:
            view.execute('BEGIN')
            for channel in ordered:
                policy = self._policies.get(channel)
                if policy is None:
                    raise RollbackDenied('missing_channel')
                current = self._current_identity(view, channel)
                if current is None:
                    raise RollbackDenied('missing_channel')
                revision, data, proofs_json = current
                _check_text(revision, 'revision')
                size = len(data)
                if (type(size) is not int or size <= 0 or size > MAX_BYTES
                        or size % PAGE_SIZE != 0):
                    raise ValueError(
                        f'artifact for channel {channel!r} must be a positive '
                        f'multiple of {PAGE_SIZE} no larger than {MAX_BYTES}')
                evidence = self._load_retained_evidence(proofs_json, channel)
                try:
                    policy.verify(channel, revision, data, evidence)
                except AdmissionDenied as exc:
                    raise RollbackDenied('policy_rejected') from exc
                digest = hashlib.sha256(data).hexdigest()
                pages = [
                    data[offset:offset + PAGE_SIZE]
                    for offset in range(0, size, PAGE_SIZE)]
                captured.append({
                    'channel': channel,
                    'revision': revision,
                    'data': data,
                    'evidence': evidence,
                    'digest': digest,
                    'size': size,
                    'pages': pages,
                })
        finally:
            view.close()

        # Capacity and name checks use one short catalog transaction; the
        # expensive durable page writes happen outside any SQLite write
        # transaction so ordinary publish traffic never blocks on the media.
        commit_db = sqlite3.connect(self.database, timeout=30, isolation_level=None)
        try:
            commit_db.execute('BEGIN IMMEDIATE')
            if commit_db.execute(
                    'SELECT 1 FROM retain_points WHERE point=?', (point,)).fetchone():
                raise RollbackDenied('point_exists')
            point_count = commit_db.execute(
                'SELECT COUNT(*) FROM retain_points').fetchone()[0]
            if point_count >= MAX_POINTS:
                raise RollbackDenied('no_capacity')
            used = {
                row[0] for row in commit_db.execute(
                    'SELECT slot FROM retain_pages')}
            needed = sum(len(item['pages']) for item in captured)
            free_slots = [slot for slot in range(slot_count) if slot not in used]
            if len(free_slots) < needed:
                raise RollbackDenied('no_capacity')
            chosen = free_slots[:needed]
            commit_db.rollback()
        except BaseException:
            try:
                commit_db.rollback()
            except sqlite3.Error:
                pass
            raise
        finally:
            commit_db.close()

        # One durable whole-slot write per body page.  A failure here reaches
        # no metadata commit: the point stays invisible and these slots are
        # reclaimed as free on the next capacity check (or on reopen).
        layout = []
        cursor = 0
        for item in captured:
            channel = item['channel']
            for page_no, page in enumerate(item['pages']):
                if len(page) != PAGE_SIZE:
                    raise ValueError('retained body page must be exactly 4096 bytes')
                slot = chosen[cursor]
                cursor += 1
                media.write(slot, page)
                layout.append((channel, page_no, slot,
                               hashlib.sha256(page).hexdigest()))

        metadata_db = sqlite3.connect(self.database, timeout=30, isolation_level=None)
        try:
            metadata_db.execute('BEGIN IMMEDIATE')
            # Re-check the cheap invariants: callers serialize the retention
            # interfaces, but a duplicate name must never be overwritten.
            if metadata_db.execute(
                    'SELECT 1 FROM retain_points WHERE point=?', (point,)).fetchone():
                raise RollbackDenied('point_exists')
            if metadata_db.execute(
                    'SELECT COUNT(*) FROM retain_points').fetchone()[0] >= MAX_POINTS:
                raise RollbackDenied('no_capacity')
            metadata_db.execute(
                'INSERT INTO retain_points (point) VALUES (?)', (point,))
            for ordinal, item in enumerate(captured):
                metadata_db.execute(
                    'INSERT INTO retain_channels '
                    '(point, channel, ordinal, revision, digest, size, proofs) '
                    'VALUES (?, ?, ?, ?, ?, ?, ?)',
                    (point, item['channel'], ordinal, item['revision'],
                     item['digest'], item['size'],
                     json.dumps(item['evidence'], sort_keys=True,
                                separators=(',', ':'))))
            for channel, page_no, slot, page_digest in layout:
                metadata_db.execute(
                    'INSERT INTO retain_pages '
                    '(point, channel, page_no, slot, digest) '
                    'VALUES (?, ?, ?, ?, ?)',
                    (point, channel, page_no, slot, page_digest))
            metadata_db.commit()
        except BaseException:
            try:
                metadata_db.rollback()
            except sqlite3.Error:
                pass
            raise
        finally:
            metadata_db.close()

        return tuple(
            (item['channel'], item['revision'], item['digest'], item['size'])
            for item in captured)

    def drop_point(self, point, media=None):
        """Release all capacity held by one retention point.

        Only the SQLite catalog is touched: the media needs no online access,
        and the active catalog is never modified.  Returns ``True`` when the
        point existed, ``False`` otherwise.
        """
        _check_text(point, 'point')
        with closing(self._connect(timeout=30)) as db, db:
            existing = db.execute(
                'SELECT 1 FROM retain_points WHERE point=?', (point,)).fetchone()
            if existing is None:
                return False
            db.execute('DELETE FROM retain_pages WHERE point=?', (point,))
            db.execute('DELETE FROM retain_channels WHERE point=?', (point,))
            db.execute('DELETE FROM retain_points WHERE point=?', (point,))
        return True

    def restore_point(self, point, expected, media):
        """Atomically roll the point's channels back to their retained bytes.

        The operator-confirmed ``expected`` identities are checked against the
        real active catalog before any media read and again inside the final
        commit transaction.  Media reads happen without a SQLite write lock,
        so an independent ``publish`` during the read phase is detected at the
        commit boundary (``stale_active``) instead of being overwritten.  The
        point is not consumed: a retry re-checks the freshly supplied
        ``expected``.  Returns the same sorted receipt shape as
        :meth:`retain_point`.
        """
        _check_text(point, 'point')
        expected = self._validate_expected(expected)
        self._check_media(media)

        view = sqlite3.connect(self.database, timeout=30, isolation_level=None)
        try:
            view.execute('BEGIN')
            rows = view.execute(
                'SELECT channel, ordinal, revision, digest, size, proofs '
                'FROM retain_channels WHERE point=? ORDER BY ordinal',
                (point,)).fetchall()
            if not rows:
                raise RollbackDenied('missing_point')
            point_channels = {row[0] for row in rows}
            if point_channels != set(expected):
                raise RollbackDenied('members_mismatch')

            entries = []
            for channel, ordinal, revision, digest, size, proofs_json in rows:
                policy = self._policies.get(channel)
                if policy is None:
                    raise RollbackDenied('missing_channel')
                want_revision, want_digest = expected[channel]
                current = self._current_identity(view, channel)
                if current is None:
                    raise RollbackDenied('stale_active')
                active_revision, active_data, _active_proofs = current
                if (active_revision != want_revision
                        or hashlib.sha256(active_data).hexdigest() != want_digest):
                    raise RollbackDenied('stale_active')
                entries.append({
                    'channel': channel,
                    'ordinal': ordinal,
                    'revision': revision,
                    'digest': digest,
                    'size': size,
                    'evidence': self._load_retained_evidence(proofs_json, channel),
                })

            page_rows = view.execute(
                'SELECT channel, page_no, slot, digest FROM retain_pages '
                'WHERE point=? ORDER BY channel, page_no', (point,)).fetchall()
            layout = {}
            for channel, page_no, slot, page_digest in page_rows:
                layout.setdefault(channel, []).append((page_no, slot, page_digest))
        finally:
            view.close()

        # Read and verify the retained bodies with no SQLite write lock held.
        restored = {}
        for entry in entries:
            channel = entry['channel']
            size = entry['size']
            if size <= 0 or size > MAX_BYTES or size % PAGE_SIZE != 0:
                raise RollbackDenied('archive_mismatch')
            pages = layout.get(channel)
            if pages is None or len(pages) != size // PAGE_SIZE:
                raise RollbackDenied('archive_mismatch')
            body = bytearray()
            for expected_page_no, (page_no, slot, page_digest) in enumerate(pages):
                if page_no != expected_page_no:
                    raise RollbackDenied('archive_mismatch')
                page = media.read(slot)
                if not isinstance(page, (bytes, bytearray)) or len(page) != PAGE_SIZE:
                    raise RollbackDenied('archive_mismatch')
                page = bytes(page)
                if hashlib.sha256(page).hexdigest() != page_digest:
                    raise RollbackDenied('archive_mismatch')
                body.extend(page)
            body = bytes(body)
            if hashlib.sha256(body).hexdigest() != entry['digest']:
                raise RollbackDenied('archive_mismatch')
            restored[channel] = body

        # Every retained body is intact; the current Policies now decide.
        for entry in entries:
            channel = entry['channel']
            try:
                self._policies[channel].verify(
                    channel, entry['revision'], restored[channel], entry['evidence'])
            except AdmissionDenied as exc:
                raise RollbackDenied('policy_rejected') from exc

        commit_db = sqlite3.connect(self.database, timeout=30, isolation_level=None)
        try:
            commit_db.execute('BEGIN IMMEDIATE')
            # Same commit boundary, whole group re-checked: any independent
            # publish during the unlocked media-read phase wins and aborts
            # the entire rollback.
            for channel in sorted(expected):
                want_revision, want_digest = expected[channel]
                current = self._current_identity(commit_db, channel)
                if current is None:
                    raise RollbackDenied('stale_active')
                active_revision, active_data, _active_proofs = current
                if (active_revision != want_revision
                        or hashlib.sha256(active_data).hexdigest() != want_digest):
                    raise RollbackDenied('stale_active')
            for entry in entries:
                channel = entry['channel']
                evidence_json = json.dumps(
                    entry['evidence'], sort_keys=True, separators=(',', ':'))
                cursor = commit_db.execute(
                    'UPDATE active SET contents=? WHERE channel=?',
                    (restored[channel], channel))
                if cursor.rowcount != 1:
                    raise RollbackDenied('stale_active')
                commit_db.execute(
                    'INSERT INTO active_meta (channel, revision, proofs) '
                    'VALUES (?, ?, ?) ON CONFLICT(channel) DO UPDATE SET '
                    'revision=excluded.revision, proofs=excluded.proofs',
                    (channel, entry['revision'], evidence_json))
            commit_db.commit()
        except BaseException:
            try:
                commit_db.rollback()
            except sqlite3.Error:
                pass
            raise
        finally:
            commit_db.close()

        return tuple(
            (entry['channel'], entry['revision'], entry['digest'], entry['size'])
            for entry in entries)

    # ------------------------------------------------------------------
    # Offline recovery material: capture and in-place repair
    # ------------------------------------------------------------------

    def capture_recovery(self, channel):
        """Capture offline recovery material for the active artifact.

        Returns ``(manifest, recovery_pages)`` where ``manifest`` round-trips
        through JSON and ``recovery_pages`` is a nested tuple parallel to
        ``manifest['recovery_digests']``.  Reading and verification use one
        pinned SQLite view of the actual artifact; nothing is written.
        """
        channel = _check_text(channel, 'channel')
        policy = self._policies.get(channel)
        if policy is None:
            raise RecoveryDenied('missing_channel', channel)

        view = sqlite3.connect(self.database, timeout=30, isolation_level=None)
        try:
            view.execute('BEGIN')
            current = self._current_identity(view, channel)
            if current is None:
                raise RecoveryDenied('missing_channel', channel)
            revision, data, proofs_json = current
        finally:
            view.close()

        revision = _check_text(revision, 'revision')
        size = len(data)
        if (type(size) is not int or size < RECOVERY_GROUP_SIZE or size > MAX_BYTES
                or size % RECOVERY_GROUP_SIZE != 0):
            raise ValueError(
                f'active artifact size must be a multiple of {RECOVERY_GROUP_SIZE} '
                f'between {RECOVERY_GROUP_SIZE} and {MAX_BYTES}')
        try:
            evidence = json.loads(proofs_json)
        except json.JSONDecodeError as exc:
            raise ValueError('stored endorsements are not valid JSON') from exc
        if not isinstance(evidence, dict) or len(evidence) > MAX_SIGNERS:
            raise ValueError('active record must carry at most 32 endorsements')
        attestations = {}
        for name, tag in evidence.items():
            _check_text(name, 'attestations signer name')
            attestations[name] = _check_hex64(tag, f'attestations[{name!r}]')

        try:
            policy.verify(channel, revision, data, evidence)
        except AdmissionDenied as exc:
            raise RecoveryDenied('policy_rejected', channel) from exc

        page_digests = [
            hashlib.sha256(data[offset:offset + PAGE_SIZE]).hexdigest()
            for offset in range(0, size, PAGE_SIZE)]
        recovery_pages = []
        recovery_digests = []
        for group_start in range(0, size, RECOVERY_GROUP_SIZE):
            group_pages = tuple(_recovery_encode(
                data[group_start:group_start + RECOVERY_GROUP_SIZE]))
            recovery_pages.append(group_pages)
            recovery_digests.append(
                [hashlib.sha256(page).hexdigest() for page in group_pages])

        manifest = {
            'format': RECOVERY_FORMAT,
            'channel': channel,
            'revision': revision,
            'size': size,
            'digest': hashlib.sha256(data).hexdigest(),
            'attestations': attestations,
            'data_digests': page_digests,
            'recovery_digests': recovery_digests,
        }
        return manifest, tuple(recovery_pages)

    def repair_active(self, manifest, read_recovery):
        """Repair the active artifact's body in place from offline material.

        ``read_recovery(group, slot)`` is a synchronous cold-storage reader
        returning a 4 KiB page or ``None``.  The current artifact and its
        evidence are read from one pinned view; damage is located from the
        manifest's per-page digests.  At most two cold reads are made for any
        group that has damaged body pages, and none for an intact group.  The
        reconstructed body is re-verified with this instance's ``Policy`` and
        committed atomically only if the catalog row still matches the record
        read at the start.  Returns ``(revision, digest)``.
        """
        if not callable(read_recovery):
            raise ValueError('read_recovery must be callable')
        norm = _check_recovery_manifest(manifest)
        channel = norm['channel']
        revision = norm['revision']
        size = norm['size']
        attestations = norm['attestations']

        policy = self._policies.get(channel)
        if policy is None:
            raise RecoveryDenied('missing_channel', channel)

        view = sqlite3.connect(self.database, timeout=30, isolation_level=None)
        try:
            view.execute('BEGIN')
            current = self._current_identity(view, channel)
            if current is None:
                raise RecoveryDenied('missing_channel', channel)
            current_revision, data, proofs_json = current
        finally:
            view.close()

        try:
            stored_evidence = json.loads(proofs_json)
        except (TypeError, json.JSONDecodeError):
            raise RecoveryDenied('stale_release', channel) from None
        if (current_revision != revision or len(data) != size
                or stored_evidence != attestations):
            raise RecoveryDenied('stale_release', channel)
        original_digest = hashlib.sha256(data).hexdigest()

        # Locate body damage strictly from the actual bytes.
        page_count = size // PAGE_SIZE
        damaged = [
            page_no for page_no in range(page_count)
            if hashlib.sha256(
                data[page_no * PAGE_SIZE:(page_no + 1) * PAGE_SIZE]).hexdigest()
            != norm['data_digests'][page_no]]

        if not damaged:
            if original_digest != norm['digest']:
                raise RecoveryDenied('unrecoverable', channel)
            try:
                policy.verify(channel, revision, data, stored_evidence)
            except AdmissionDenied as exc:
                raise RecoveryDenied('policy_rejected', channel) from exc
            return revision, original_digest

        # The manifest lists two parity pages, so any two damaged body pages
        # per group are recoverable; three or more are always refused.  Check
        # this before any cold read so over-budget damage costs no access.
        damaged_by_group = {}
        for page_no in damaged:
            damaged_by_group.setdefault(
                page_no // RECOVERY_GROUP_PAGES, []).append(page_no)
        for group_no, pages in damaged_by_group.items():
            if (len(pages) > RECOVERY_MAX_ERRORS
                    or len(pages) > len(norm['recovery_digests'][group_no])):
                raise RecoveryDenied('unrecoverable', channel)

        repaired = bytearray(data)
        for group_no in sorted(damaged_by_group):
            pages = damaged_by_group[group_no]
            slots = norm['recovery_digests'][group_no]

            surviving = {}
            for offset in range(RECOVERY_GROUP_PAGES):
                page_no = group_no * RECOVERY_GROUP_PAGES + offset
                if page_no not in pages:
                    start = page_no * PAGE_SIZE
                    surviving[offset] = bytes(data[start:start + PAGE_SIZE])

            # The cold-storage and damage budgets are per group: a body fault
            # plus a bad or missing cold page counts as two faults, and one
            # group is read at most twice.  Each distinct slot is requested at
            # most once.  We need one valid parity page per damaged body page.
            valid = 0
            attempted = 0
            for slot in range(len(slots)):
                if valid >= len(pages) or attempted >= RECOVERY_READ_LIMIT:
                    break
                attempted += 1
                page = read_recovery(group_no, slot)
                if (not isinstance(page, (bytes, bytearray))
                        or len(page) != PAGE_SIZE
                        or hashlib.sha256(page).hexdigest() != slots[slot]):
                    # Missing or corrupted cold page counts as one fault.
                    continue
                surviving[RECOVERY_GROUP_PAGES + slot] = bytes(page)
                valid += 1
            if valid < len(pages):
                raise RecoveryDenied('unrecoverable', channel)

            recovered = _recovery_solve(surviving)
            if recovered is None:
                raise RecoveryDenied('unrecoverable', channel)
            for page_no in pages:
                offset = page_no % RECOVERY_GROUP_PAGES
                page_bytes = recovered[offset]
                if (hashlib.sha256(page_bytes).hexdigest()
                        != norm['data_digests'][page_no]):
                    raise RecoveryDenied('unrecoverable', channel)
                start = page_no * PAGE_SIZE
                repaired[start:start + PAGE_SIZE] = page_bytes

        repaired = bytes(repaired)
        if hashlib.sha256(repaired).hexdigest() != norm['digest']:
            raise RecoveryDenied('unrecoverable', channel)

        try:
            policy.verify(channel, revision, repaired, stored_evidence)
        except AdmissionDenied as exc:
            raise RecoveryDenied('policy_rejected', channel) from exc

        commit_db = sqlite3.connect(self.database, timeout=30, isolation_level=None)
        try:
            commit_db.execute('BEGIN IMMEDIATE')
            current = self._current_identity(commit_db, channel)
            if current is None:
                raise RecoveryDenied('stale_release', channel)
            commit_revision, commit_data, commit_proofs = current
            if (commit_revision != revision or len(commit_data) != size
                    or hashlib.sha256(commit_data).hexdigest() != original_digest):
                raise RecoveryDenied('stale_release', channel)
            try:
                commit_evidence = json.loads(commit_proofs)
            except (TypeError, json.JSONDecodeError):
                raise RecoveryDenied('stale_release', channel) from None
            if commit_evidence != stored_evidence:
                raise RecoveryDenied('stale_release', channel)
            cursor = commit_db.execute(
                'UPDATE active SET contents=? WHERE channel=?',
                (repaired, channel))
            if cursor.rowcount != 1:
                raise RecoveryDenied('stale_release', channel)
            commit_db.commit()
        except BaseException:
            try:
                commit_db.rollback()
            except sqlite3.Error:
                pass
            raise
        finally:
            commit_db.close()
        return revision, norm['digest']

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

    # ------------------------------------------------------------------
    # Offline image assembly (build_image)
    # ------------------------------------------------------------------

    @staticmethod
    def _validate_image_channels(channels):
        if isinstance(channels, (str, bytes)):
            raise ValueError('channels must be a sequence of channel name strings')
        try:
            names = list(channels)
        except TypeError as exc:
            raise ValueError('channels must be a sequence of channel name strings') from exc
        if not 1 <= len(names) <= MAX_IMAGE_CHANNELS:
            raise ValueError(f'channels must contain 1 to {MAX_IMAGE_CHANNELS} distinct names')
        normalized = []
        seen = set()
        for name in names:
            _check_text(name, 'channel')
            if name in seen:
                raise ValueError(f'duplicate channel name: {name!r}')
            seen.add(name)
            normalized.append(name)
        return normalized

    @staticmethod
    def _validate_image_profiles(profiles, channel_set):
        if not isinstance(profiles, dict) or not 1 <= len(profiles) <= MAX_IMAGES_PROFILES:
            raise ValueError('profiles must map 1 to 2 names to root channel sequences')
        normalized = {}
        for name, roots in profiles.items():
            _check_text(name, 'profile name')
            if isinstance(roots, (str, bytes)):
                raise ValueError(f'profile {name!r} roots must be a sequence of channel names')
            try:
                items = list(roots)
            except TypeError as exc:
                raise ValueError(
                    f'profile {name!r} roots must be a sequence of channel names') from exc
            if not 1 <= len(items) <= MAX_IMAGE_ROOTS:
                raise ValueError(
                    f'profile {name!r} must list 1 to {MAX_IMAGE_ROOTS} root channels')
            seen = set()
            for root in items:
                _check_text(root, 'root channel')
                if root in seen:
                    raise ValueError(f'profile {name!r} repeats root channel {root!r}')
                if root not in channel_set:
                    raise ValueError(
                        f'profile {name!r} root {root!r} is not a candidate channel')
                seen.add(root)
            normalized[name] = tuple(items)
        return normalized

    def build_image(self, channels, profiles, image_path, *, slots, work_dir):
        """Assemble approved channel components into one offline slot image.

        ``channels`` names 1..8 candidate channels; their signed bytes come
        from one pinned ``read_batch`` read view (same endorsements and the
        same cross-channel credential rule).  ``profiles`` maps 1..2
        configuration names to 1..4 root channel names.  For each profile the
        declared dependency providers are resolved; every distinct logical
        page across all profiles' visible files occupies one 4 KiB slot.
        ``image_path`` becomes visible only after the whole image is written;
        ``work_dir`` is the caller's dedicated empty directory and is empty
        again on return.

        Returns a JSON-round-trippable descriptor for ``MountedImage``.
        """
        names = self._validate_image_channels(channels)
        channel_set = set(names)
        profile_roots = self._validate_image_profiles(profiles, channel_set)
        if type(slots) is not int or not 1 <= slots <= 512:
            raise ValueError('slots must be an integer from 1 to 512')
        work_path = Path(work_dir)
        if not work_path.is_dir():
            raise ValueError('work_dir must be an existing directory')
        if any(work_path.iterdir()):
            raise ValueError('work_dir must be empty')
        out_path = Path(image_path)
        if not out_path.parent.is_dir():
            raise ValueError('image_path parent directory must exist')
        if os.path.lexists(out_path):
            raise ValueError('image_path must not already exist')

        # Fetch every candidate through read_batch's own admission path so the
        # same pinned view and cross-channel credential rule apply.  Any
        # rejected candidate propagates its original exception.
        sink = _ImageSink()
        self.read_batch(names, sink, work_dir=work_path)
        components = {}
        for channel in names:
            components[channel] = _parse_component(channel, sink.bodies[channel])

        # A profile is usable when at least one closed dependency selection
        # exists whose visible paths do not conflict.  Selections that differ
        # only in the same union of pages are equivalent for packing; keep
        # the first (declaration order) and prune selections whose page set
        # is a strict superset of another's.
        options = {}
        for profile in sorted(profile_roots):
            choices = []
            for selection in _image_selections(profile_roots[profile], components):
                files, conflict = _image_namespace(selection, components)
                if conflict is not None:
                    continue
                choices.append((selection, _image_page_set(files), files))
            if not choices:
                raise ImageDenied('namespace_conflict')
            choices = _prune_image_options(choices)
            options[profile] = [(selection, files) for selection, _pages, files in choices]

        # Pages are shared across profiles, so a single profile showing more
        # distinct pages than ``slots`` can never fit.  That is the capacity
        # floor: if it exceeds ``slots`` the namespaces exist but cannot fit,
        # so report capacity rather than conflict.
        minimum = max(min(len(_image_page_set(files)) for _sel, files in choices)
                      for choices in options.values())
        if minimum > slots:
            raise ImageDenied('no_capacity')

        # Try every per-profile combination until one packs into ``slots``.
        # The floor guarantees at least the minimal combination fits, so the
        # loop always finds one; anything else would be a bug, not a denial.
        packed = None
        for combo in _image_combinations(options):
            files_by_profile = {profile: files for profile, (_sel, files) in combo.items()}
            result = _image_pack(files_by_profile, slots)
            if result is not None:
                packed = (combo, result)
                break
        if packed is None:
            raise ImageDenied('no_capacity')

        combo, (slot_for_digest, slot_pages) = packed
        chosen = {profile: combo[profile][0] for profile in combo}
        files_by_profile = {profile: combo[profile][1] for profile in combo}
        image_size = len(slot_pages) * PAGE_SIZE
        descriptor = _image_descriptor(files_by_profile, chosen, slot_for_digest, image_size)
        encoded = json.dumps(descriptor, ensure_ascii=False).encode('utf-8')
        if len(encoded) > MAX_IMAGE_DESCRIPTOR_BYTES:
            raise ValueError('descriptor exceeds the 256 KiB limit')

        _write_image(out_path, slot_pages, slots)
        return descriptor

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
