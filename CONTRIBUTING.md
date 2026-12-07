# Contributing

## Dev and tests

```sh
uv sync
deploy/dev/make-certs.sh
docker compose -f deploy/dev/compose.yaml up -d --build
uv run playwright install chromium
uv run pytest
```

The dev stack serves `*.pk.test` on `127.0.0.1:8573` (Chromium is pointed at it with
host-resolver rules and an SPKI pin; dev certs are git-ignored), the 443 admin at
`admin.pk.test`, and the LAN admin on `127.0.0.1:8574` (password `devpass`). It includes
deliberately misconfigured routers so lint has something to find. Unit tests run without
it (a software authenticator drives real WebAuthn verification); `tests/test_e2e.py`
needs it and is skipped otherwise.

## Releases

Releases are `vX.Y.Z` git tags following Semantic Versioning;
[CHANGELOG.md](CHANGELOG.md) lists what each one changed. The running version shows in
the admin bar, in the first log line, and from `gatewayctl --version`.

To cut a release:

1. Move the `Unreleased` notes in CHANGELOG.md under a new `## X.Y.Z - YYYY-MM-DD`
   heading, leaving an empty `Unreleased` above it.
2. Set the version in `gateway/__init__.py` and `pyproject.toml`, then run `uv lock`
   (`tests/test_version.py` checks they agree and that the changelog has the entry).
3. Commit, then tag and push: `git tag -a vX.Y.Z -m vX.Y.Z && git push origin main vX.Y.Z`.
