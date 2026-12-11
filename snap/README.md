# Snap source and dependency updates

Grummage builds from the reviewed repository checkout (`source: .`). Its snap
version must match `[project].version` in `pyproject.toml`; the build fails if
these disagree. Application releases use `release.py` to update both versions
together. A dependency refresh does not replace application source with an older
release tag or invent a new application version. The exact packaging commit is
the source identity used for build and installed-test evidence.

`grype-lock.json` records the bundled Grype release and SHA-256 for each supported
architecture. With Python 3.11 or later:

```sh
python3 scripts/snap-dependencies.py check
python3 scripts/test-snap-dependencies.py
python3 scripts/snap-dependencies.py update
```

The updater resolves the latest stable Grype release, requires every architecture
asset and checksum, and compares GitHub's asset digest when available. It rejects
downgrades and changed checksums for the currently locked release. A failed update
leaves the existing lock unchanged. Review the resulting lock diff. Each build
downloads its exact archive, verifies the committed checksum, and extracts only
the regular `grype` executable. It does not fetch new checksums during the build.

The scheduled workflow opens a dependency PR and explicitly dispatches the build
workflow on that branch. This is necessary because a PR created with the default
GitHub token does not trigger ordinary PR workflows. The workflow never merges or
publishes. Review the exact PR head's build, Store review and strict installed
checks before merging; stable promotion is manual.

Installed checks validate help, the Python distribution's version, and execution
of the bundled Grype at the locked version. They retain command output and
`test-results/result.json`.

`python3 scripts/terminal-test.py` runs the installed Python application in a real
terminal using two original vulnerability records and a test-owned SPDX document.
Its driver substitutes only Grype's external process responses, checking the
actual SBOM and explanation input passed by the application. The CLI, file loader,
worker, UI and key actions are the installed implementation. The driver verifies
that the imported application comes from the installed snap, not this checkout.
View switching, h/j/k/l movement, Enter selection, search/next/previous, details,
explanation and quit/reopen checks retain transcripts, module hashes, debug logs
and scanner-call records under `test-results/terminal/`.

These deterministic UI checks do not claim live database scanning or Grype's
vulnerability-detection accuracy. The bundled real Grype is checked separately.
Foreign architecture hashes are pinned, but amd64 CI does not establish their
runtime compatibility. For native development, use `--native-python PATH` with an
environment containing Grummage and Grype; its evidence explicitly records that
it is not an installed-snap run.

Run the updater and binary installer only in a trusted checkout/staging directory
without concurrent writers. Temporary files are created exclusively, permissions
are set before closing them (by file descriptor where supported), and completed
files replace the destination atomically. Existing destination symlinks are
replaced without following their targets. The scripts do not protect a directory
whose owner allows another process to replace its entries concurrently.
