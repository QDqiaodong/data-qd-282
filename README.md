# Threshold release admission

`Releases.publish` reads a small build artifact and checks statements from enough distinct signers trusted for the target deployment channel. Each HMAC-SHA-256 statement authenticates the channel, revision and SHA-256 of the bytes. A successful publish atomically puts the approved bytes and their evidence into a local SQLite channel catalog. An invalid candidate leaves the previous entry intact.

`Releases.read` applies the policy supplied to that reader to the stored artifact and evidence before returning its revision and bytes. An operator can reopen with revised policy and immediately stop a reader from distributing artifacts supported by revoked signers. An admitted artifact is limited to 1 MiB. Each reader owns its policy snapshot. Coordinating rollout to multiple readers is the application's responsibility. HMAC proofs are for a trusted symmetric-key deployment where the verifier holds signing keys. There is no third-party nonrepudiation. The demo uses synthetic bytes and deliberately public fixture keys in a temporary database.

Python 3.9+ and its standard library. No packages to install.

```sh
python3 -m venv .venv
.venv/bin/python -m pip check
.venv/bin/python -B -m unittest -v
.venv/bin/python -B demo.py
```

```text
served=('v1', b'approved bytes') denied=['modified artifact', 'revoked signer']
```
