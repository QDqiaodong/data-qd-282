"""Reference trusted worker module for :class:`admission.RolloutService`.

The rollout service starts one fresh operating-system process per generation
and imports this module by name.  The module only has to provide two callables:

* ``prepare(channel, revision, digest, data)`` runs once per generation with
  the exact verified artifact bytes and returns an in-process ``context``.
  Returning normally IS the readiness signal: the service then performs its
  final catalog re-verification and admits the generation.  Raising, being
  killed or exiting before the return makes ``replace`` report
  ``prepare_failed``; blocking past ``ready_timeout`` reports
  ``prepare_timeout``.
* ``serve(context, conn)`` receives one blocking
  :class:`socket.socket` already assigned to this generation.  It may handle
  any number of requests on that one connection and may use the context from
  multiple threads (the service may dispatch several connections at once up
  to ``max_sessions``).  When ``serve`` returns or raises, the service closes
  the connection and releases the session slot.

The ``ROLLOUT_WORKER_DIR`` hook directory and the line protocol below are
only used by ``rollout_min_example.py`` and the external acceptance driver to
create deterministic prepare stop points and quota barriers.  A real worker
can ignore every environment variable and implement its own protocol.

Line protocol used by the examples (one JSON reply per request line):

* ``ping <tag>`` -- answer and keep the connection open for more requests.
* ``one <tag>``  -- answer once and return, so the service closes the conn
  and frees the session slot (used to drain waiting connections).
* ``hold <id>``  -- record a barrier marker, wait for ``hold-go-<id>`` in the
  hook directory, answer and return (session-slot quota probe).
"""
from __future__ import annotations

import json
import os
import time

HOOK_DIR = os.environ.get('ROLLOUT_WORKER_DIR')
HOOK_WAIT_SECONDS = 30.0


def _hook_path(name):
    return os.path.join(HOOK_DIR, name) if HOOK_DIR else None


def _write_marker(name, payload):
    if not HOOK_DIR:
        return
    try:
        with open(_hook_path(name), 'w', encoding='utf-8') as handle:
            json.dump(payload, handle)
    except OSError:
        pass


def _wait_file(name, timeout=HOOK_WAIT_SECONDS):
    """Wait for a hook trigger file; return its stripped content."""
    path = _hook_path(name)
    if path is None:
        return 'proceed'
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if os.path.exists(path):
            try:
                with open(path, 'r', encoding='utf-8') as handle:
                    return handle.read().strip() or 'proceed'
            except OSError:
                return 'proceed'
        time.sleep(0.01)
    return 'proceed'


def prepare(channel, revision, digest, data):
    context = {
        'pid': os.getpid(),
        'channel': channel,
        'revision': revision,
        'digest': digest,
        'data_len': len(data),
    }
    if HOOK_DIR:
        os.makedirs(HOOK_DIR, exist_ok=True)
        attempt = os.environ.get('ROLLOUT_WORKER_ATTEMPT', 'default')
        _write_marker(f'entered-{attempt}.json', context)
        mode = 'fast'
        try:
            with open(_hook_path(f'mode-{attempt}'), 'r', encoding='utf-8') as handle:
                mode = handle.read().strip() or 'fast'
        except OSError:
            pass
        if mode == 'block':
            action = _wait_file(f'go-{attempt}')
            if action == 'exit':
                # Simulate a candidate process dying before prepare returns.
                _write_marker(f'exited-{attempt}.json', {'pid': os.getpid()})
                os._exit(42)
        _write_marker(f'prepared-{attempt}.json', context)
    return context


def _send_reply(stream, context, extra):
    reply = {
        'ok': 1,
        'pid': context['pid'],
        'rev': context['revision'],
        'digest': context['digest'],
    }
    reply.update(extra)
    stream.write((json.dumps(reply, separators=(',', ':')) + '\n').encode('utf-8'))
    stream.flush()


def serve(context, conn):
    if HOOK_DIR:
        try:
            with open(_hook_path('served.log'), 'a', encoding='utf-8') as log:
                log.write(json.dumps({
                    'pid': context['pid'],
                    'rev': context['revision'],
                    'digest': context['digest'],
                }) + '\n')
        except OSError:
            pass
    stream = conn.makefile('rwb')
    try:
        for raw_line in stream:
            line = raw_line.decode('utf-8', 'replace').strip()
            if not line:
                continue
            parts = line.split()
            command = parts[0]
            tag = parts[1] if len(parts) > 1 else ''

            if command == 'hold':
                hold_id = tag or 'hold'
                _write_marker(f'hold-entered-{hold_id}.json',
                              {'pid': context['pid'], 'id': hold_id})
                _wait_file(f'hold-go-{hold_id}')
                _send_reply(stream, context, {'cmd': 'hold', 'held': hold_id})
                return

            _send_reply(stream, context, {'cmd': command, 'tag': tag})
            if command == 'one':
                # One request per connection: serve returns, the service closes
                # the connection and releases the global session slot.
                return
            # ``ping`` (and any other line) keeps the connection and the
            # session alive so the same generation keeps owning it.
    finally:
        try:
            stream.close()
        except OSError:
            pass
