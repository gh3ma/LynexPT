# Evidence management

## Raw artifacts

Every scanner's raw output is written by `ArtifactStorage` (`lynexpt/artifacts/storage.py`):

```text
data/artifacts/scans/<scan_id>/<tool>/<tool>_<random>.<ext>
```

- **Paths** are built only from validated internal values (scan id, tool name) plus a random
  component. Scanner output and target strings never become file names. Every resolved path is
  checked to stay inside the artifact root, following symlinks.
- **Atomic writes**: content goes to a temporary file in the destination directory and is then
  renamed into place.
- **Integrity**: the SHA-256 of what was written is stored on the `RawArtifact` row and can be
  re-verified at any time; the scan page shows each artifact's status (`ok`, `modified`,
  `missing`, `unreadable`, `unsafe_path`, `no_digest`).
- **Size limits**: output above `MAX_ARTIFACT_BYTES` is stored truncated and flagged with its
  original size; output above `ARTIFACT_HARD_LIMIT_BYTES` is refused.
- **Relative paths** are stored, so the data directory can be moved.

## Evidence

`Evidence` rows attach proof to a finding: HTTP request/response excerpts, matcher output, nmap
service lines, or agent validation results. Each row may point into a raw artifact (offset and
length) and carries a content hash used for deduplication.

### Redaction

`lynexpt/artifacts/evidence_redaction.py` runs **before** evidence is stored:

- values of sensitive headers (`Authorization`, `Cookie`, `Set-Cookie`, API-key and token
  headers, CSRF tokens, cloud security tokens, …);
- credentials in URLs (`user:password@`) and sensitive query parameters;
- secret-looking fields in JSON and form bodies;
- bearer tokens and similar patterns in free text.

Method, path, status line, non-sensitive headers and body structure are preserved so the evidence
stays useful. Raw artifacts on disk are **not** redacted — they are the unmodified tool output.
Treat `data/` as sensitive.

Command lines are redacted separately (`lynexpt/execution/redaction.py`) before they reach logs,
scan logs or the UI.

## Re-import

`lynexpt.artifacts.reimport.reimport_artifact()` re-parses a stored artifact (after verifying its
hash) through the same importer and persister. Re-importing identical bytes into the same scan is
idempotent. There is no UI or CLI command for this yet.

## Retention

Each artifact records a retention period (`ARTIFACT_RETENTION_DAYS`, default 30).
`lynexpt/artifacts/retention.py` can list expired artifacts, but **nothing is deleted
automatically** — raw artifacts are the evidence trail behind every finding, so removal is a
deliberate operator action. Deleting a scan or target through the API removes database rows; the
files under `data/artifacts/` stay until you remove them.

## Reports

`GET /api/v1/scans/{id}/report/json` and `/report/html` (or `lynexpt report <id>`) write
`reports/scan_<id>_report.{json,html}` and return the file. Reports include target, stages,
assets, services, endpoints, observations and findings. HTML reports are self-contained (inline
CSS, no scripts) and escape all scanner-provided text.

Reports describe real systems and may contain sensitive details. Do not commit them or attach
them to public issues.
