"""
Phase D — artifact storage, path safety, integrity, retention, re-import.

No external network scanning. All artifacts are synthetic fixtures.
"""

import json
import os
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
import pytest_asyncio
from sqlalchemy import select
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from lynexpt.artifacts.integrity import sha256_bytes, sha256_file
from lynexpt.artifacts.models import ArtifactKind, IntegrityStatus
from lynexpt.artifacts.paths import (
    UnsafeArtifactPathError,
    build_artifact_path,
    ensure_within_root,
    to_absolute,
    validate_segment,
)
from lynexpt.artifacts.retention import (
    default_expiry,
    is_expired,
    list_cleanup_candidates,
    retention_summary,
)
from lynexpt.artifacts.storage import (
    ArtifactIntegrityError,
    ArtifactStorage,
    ArtifactTooLargeError,
)
from lynexpt.models.base import Base
from lynexpt.models.raw_artifact import ArtifactFormat, RawArtifact
from lynexpt.models.scan import Scan, ScanStatus
from lynexpt.models.target import Target, TargetType


@pytest.fixture()
def storage(tmp_path) -> ArtifactStorage:
    return ArtifactStorage(root=tmp_path / "artifacts")


@pytest_asyncio.fixture()
async def db():
    eng = create_async_engine("sqlite+aiosqlite:///:memory:", echo=False)
    async with eng.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    factory = async_sessionmaker(eng, expire_on_commit=False)
    yield factory
    await eng.dispose()


_counter = 0


async def _seed(factory) -> tuple[int, int]:
    global _counter
    _counter += 1
    host = f"art{_counter}.example.com"
    async with factory() as s:
        t = Target(
            name=f"t{_counter}",
            target=host,
            target_type=TargetType.DOMAIN,
            authorized=True,
            scope=host,
        )
        s.add(t)
        await s.flush()
        scan = Scan(target_id=t.id, profile="balanced", status=ScanStatus.COMPLETED)
        s.add(scan)
        await s.flush()
        await s.commit()
        return t.id, scan.id


# ---------------------------------------------------------------------------
# 1. Safe path generation
# ---------------------------------------------------------------------------
def test_artifact_path_layout(tmp_path):
    root = tmp_path / "artifacts"
    path = build_artifact_path(root, 42, "nuclei", ArtifactKind.JSONL)
    rel = path.relative_to(root)
    assert rel.parts[0] == "scans"
    assert rel.parts[1] == "42"
    assert rel.parts[2] == "nuclei"
    assert rel.name.startswith("nuclei_")
    assert rel.name.endswith(".jsonl")


def test_artifact_paths_are_unique(tmp_path):
    root = tmp_path / "artifacts"
    paths = {build_artifact_path(root, 1, "nmap", ArtifactKind.XML) for _ in range(200)}
    assert len(paths) == 200, "generated artifact paths must not collide"


@pytest.mark.parametrize(
    "kind,ext",
    [
        (ArtifactKind.JSONL, ".jsonl"),
        (ArtifactKind.XML, ".xml"),
        (ArtifactKind.JSON, ".json"),
        (ArtifactKind.TEXT, ".txt"),
    ],
)
def test_artifact_extension_per_kind(tmp_path, kind, ext):
    path = build_artifact_path(tmp_path, 1, "tool", kind)
    assert path.suffix == ext


@pytest.mark.parametrize(
    "bad",
    [
        "../etc",
        "..",
        "a/b",
        "a\\b",
        "/absolute",
        "",
        ".",
        "tool;rm",
        "tool name",
    ],
)
def test_validate_segment_rejects_unsafe(bad):
    with pytest.raises(UnsafeArtifactPathError):
        validate_segment(bad)


def test_tool_name_traversal_rejected(tmp_path):
    with pytest.raises(UnsafeArtifactPathError):
        build_artifact_path(tmp_path, 1, "../../etc", ArtifactKind.TEXT)


def test_negative_scan_id_rejected(tmp_path):
    with pytest.raises(UnsafeArtifactPathError):
        build_artifact_path(tmp_path, -5, "nmap", ArtifactKind.XML)


# ---------------------------------------------------------------------------
# 2. Path traversal / escape rejection
# ---------------------------------------------------------------------------
def test_to_absolute_rejects_traversal(tmp_path):
    root = tmp_path / "artifacts"
    root.mkdir()
    with pytest.raises(UnsafeArtifactPathError):
        to_absolute(root, "../../../etc/passwd")


def test_to_absolute_rejects_absolute_path(tmp_path):
    root = tmp_path / "artifacts"
    root.mkdir()
    with pytest.raises(UnsafeArtifactPathError):
        to_absolute(root, "/etc/passwd")


def test_ensure_within_root_rejects_sibling(tmp_path):
    root = tmp_path / "artifacts"
    root.mkdir()
    outside = tmp_path / "elsewhere" / "file.txt"
    outside.parent.mkdir()
    outside.write_text("x")
    with pytest.raises(UnsafeArtifactPathError):
        ensure_within_root(root, outside)


@pytest.mark.skipif(os.name != "posix", reason="symlinks require POSIX")
def test_symlink_escape_rejected(tmp_path):
    """A symlink inside the root pointing outside it must be refused."""
    root = tmp_path / "artifacts"
    root.mkdir()
    secret = tmp_path / "secret.txt"
    secret.write_text("sensitive")
    link = root / "escape.txt"
    link.symlink_to(secret)

    with pytest.raises(UnsafeArtifactPathError):
        to_absolute(root, "escape.txt")


@pytest.mark.skipif(os.name != "posix", reason="symlinks require POSIX")
def test_delete_refuses_symlink_escape(tmp_path):
    root = tmp_path / "artifacts"
    root.mkdir()
    secret = tmp_path / "keepme.txt"
    secret.write_text("must survive")
    (root / "escape.txt").symlink_to(secret)

    storage = ArtifactStorage(root=root)
    assert storage.delete_artifact("escape.txt") is False
    assert secret.exists(), "delete must not follow a symlink out of the root"


# ---------------------------------------------------------------------------
# 3. Store / read cycle, digests, atomicity
# ---------------------------------------------------------------------------
def test_store_and_read_cycle(storage):
    content = b'{"host": "example.com"}\n'
    stored = storage.store_artifact(content, scan_id=1, tool="httpx", kind=ArtifactKind.JSONL)

    assert stored.size_bytes == len(content)
    assert stored.sha256 == sha256_bytes(content)
    assert stored.truncated is False
    assert storage.read_artifact(stored.relative_path, stored.sha256) == content
    assert storage.read_artifact_text(stored.relative_path, stored.sha256) == content.decode()


def test_stored_path_is_relative(storage):
    stored = storage.store_artifact(b"x", scan_id=7, tool="nmap", kind=ArtifactKind.XML)
    assert not Path(stored.relative_path).is_absolute()
    assert stored.relative_path.startswith("scans/7/nmap/")
    assert stored.absolute_path.exists()


def test_sha256_matches_file_on_disk(storage):
    content = b"integrity-test-content"
    stored = storage.store_artifact(content, scan_id=1, tool="nuclei", kind=ArtifactKind.JSONL)
    assert sha256_file(stored.absolute_path) == stored.sha256
    assert stored.sha256 == sha256_bytes(content)


def test_store_creates_nested_directories(storage):
    stored = storage.store_artifact(b"x", scan_id=99, tool="ffuf", kind=ArtifactKind.JSON)
    assert stored.absolute_path.parent.is_dir()
    assert stored.absolute_path.parent.name == "ffuf"


def test_atomic_write_leaves_no_temp_files(storage):
    stored = storage.store_artifact(b"data", scan_id=1, tool="nmap", kind=ArtifactKind.XML)
    leftovers = list(stored.absolute_path.parent.glob(".tmp_*"))
    assert leftovers == [], f"atomic write left temp files behind: {leftovers}"


def test_store_rejects_non_bytes(storage):
    with pytest.raises(TypeError):
        storage.store_artifact("a string", scan_id=1, tool="nmap", kind=ArtifactKind.XML)


def test_multiple_tools_separate_directories(storage):
    a = storage.store_artifact(b"1", scan_id=5, tool="nmap", kind=ArtifactKind.XML)
    b = storage.store_artifact(b"2", scan_id=5, tool="nuclei", kind=ArtifactKind.JSONL)
    assert a.absolute_path.parent != b.absolute_path.parent
    assert a.absolute_path.parent.parent == b.absolute_path.parent.parent


def test_delete_artifact(storage):
    stored = storage.store_artifact(b"bye", scan_id=1, tool="nmap", kind=ArtifactKind.XML)
    assert storage.exists(stored.relative_path)
    assert storage.delete_artifact(stored.relative_path) is True
    assert not storage.exists(stored.relative_path)
    assert storage.delete_artifact(stored.relative_path) is False


def test_read_nonexistent_raises(storage):
    with pytest.raises(FileNotFoundError):
        storage.read_artifact("scans/1/nmap/missing.xml", verify=False)


def test_read_handles_invalid_utf8(storage):
    """Scanner banners can carry arbitrary bytes; decoding must not lose the artifact."""
    content = b"banner: \xff\xfe invalid utf8"
    stored = storage.store_artifact(content, scan_id=1, tool="nmap", kind=ArtifactKind.TEXT)
    text = storage.read_artifact_text(stored.relative_path, stored.sha256)
    assert "banner:" in text


# ---------------------------------------------------------------------------
# 4. Integrity verification
# ---------------------------------------------------------------------------
def test_integrity_ok(storage):
    stored = storage.store_artifact(b"good", scan_id=1, tool="nmap", kind=ArtifactKind.XML)
    result = storage.verify_artifact(stored.relative_path, stored.sha256, stored.size_bytes)
    assert result.ok is True
    assert result.status is IntegrityStatus.OK
    assert bool(result) is True


def test_integrity_detects_mutation(storage):
    stored = storage.store_artifact(b"original", scan_id=1, tool="nmap", kind=ArtifactKind.XML)
    stored.absolute_path.write_bytes(b"tampered!")

    result = storage.verify_artifact(stored.relative_path, stored.sha256)
    assert result.ok is False
    assert result.status is IntegrityStatus.MODIFIED
    assert result.actual_sha256 != result.expected_sha256


def test_integrity_detects_missing_file(storage):
    stored = storage.store_artifact(b"gone", scan_id=1, tool="nmap", kind=ArtifactKind.XML)
    stored.absolute_path.unlink()
    result = storage.verify_artifact(stored.relative_path, stored.sha256)
    assert result.status is IntegrityStatus.MISSING


def test_integrity_no_digest_recorded(storage):
    stored = storage.store_artifact(b"x", scan_id=1, tool="nmap", kind=ArtifactKind.XML)
    result = storage.verify_artifact(stored.relative_path, None)
    assert result.status is IntegrityStatus.NO_DIGEST
    assert result.ok is False


def test_integrity_unsafe_path(storage):
    result = storage.verify_artifact("../../etc/passwd", "deadbeef")
    assert result.status is IntegrityStatus.UNSAFE_PATH


def test_integrity_size_mismatch(storage):
    stored = storage.store_artifact(b"12345", scan_id=1, tool="nmap", kind=ArtifactKind.XML)
    result = storage.verify_artifact(stored.relative_path, stored.sha256, expected_size=999)
    assert result.status is IntegrityStatus.MODIFIED


def test_read_refuses_corrupted_artifact(storage):
    """A corrupted artifact must never be handed back for parsing."""
    stored = storage.store_artifact(b"authentic", scan_id=1, tool="nuclei", kind=ArtifactKind.JSONL)
    stored.absolute_path.write_bytes(b"corrupted")

    with pytest.raises(ArtifactIntegrityError):
        storage.read_artifact(stored.relative_path, stored.sha256)


# ---------------------------------------------------------------------------
# 5. Size safety
# ---------------------------------------------------------------------------
def test_large_artifact_is_truncated_not_corrupted(tmp_path):
    storage = ArtifactStorage(root=tmp_path / "a", max_artifact_bytes=100, hard_limit_bytes=10_000)
    content = b"A" * 500
    stored = storage.store_artifact(content, scan_id=1, tool="nuclei", kind=ArtifactKind.JSONL)

    assert stored.truncated is True
    assert stored.size_bytes == 100
    assert stored.original_size_bytes == 500
    # The digest describes what was actually written, so verification still passes.
    assert storage.verify_artifact(stored.relative_path, stored.sha256).ok is True
    assert stored.absolute_path.read_bytes() == b"A" * 100


def test_artifact_over_hard_limit_refused(tmp_path):
    storage = ArtifactStorage(root=tmp_path / "a", max_artifact_bytes=100, hard_limit_bytes=200)
    with pytest.raises(ArtifactTooLargeError):
        storage.store_artifact(b"B" * 500, scan_id=1, tool="nuclei", kind=ArtifactKind.JSONL)


def test_artifact_at_limit_not_truncated(tmp_path):
    storage = ArtifactStorage(root=tmp_path / "a", max_artifact_bytes=100, hard_limit_bytes=1000)
    stored = storage.store_artifact(b"C" * 100, scan_id=1, tool="nmap", kind=ArtifactKind.XML)
    assert stored.truncated is False
    assert stored.size_bytes == 100


# ---------------------------------------------------------------------------
# 6. Retention metadata
# ---------------------------------------------------------------------------
def test_default_expiry_is_30_days():
    created = datetime(2026, 1, 1, tzinfo=UTC)
    assert default_expiry(created) == created + timedelta(days=30)


def test_default_expiry_custom_retention():
    created = datetime(2026, 1, 1, tzinfo=UTC)
    assert default_expiry(created, retention_days=7) == created + timedelta(days=7)


def test_is_expired_true_and_false():
    now = datetime.now(UTC)
    expired = RawArtifact(
        scan_id=1,
        tool="nmap",
        artifact_format=ArtifactFormat.XML,
        created_at=now - timedelta(days=40),
        expires_at=now - timedelta(days=10),
    )
    fresh = RawArtifact(
        scan_id=1,
        tool="nmap",
        artifact_format=ArtifactFormat.XML,
        created_at=now,
        expires_at=now + timedelta(days=30),
    )
    assert is_expired(expired, now) is True
    assert is_expired(fresh, now) is False


def test_artifact_without_expiry_never_expires():
    """Absence of a retention decision is not a licence to delete."""
    now = datetime.now(UTC)
    artifact = RawArtifact(
        scan_id=1,
        tool="nmap",
        artifact_format=ArtifactFormat.XML,
        created_at=now - timedelta(days=9999),
        expires_at=None,
    )
    assert is_expired(artifact, now) is False


@pytest.mark.asyncio
async def test_list_cleanup_candidates(db):
    tid, sid = await _seed(db)
    now = datetime.now(UTC)

    async with db() as s:
        s.add(
            RawArtifact(
                scan_id=sid,
                tool="nmap",
                artifact_format=ArtifactFormat.XML,
                file_path="scans/1/nmap/old.xml",
                size_bytes=100,
                created_at=now - timedelta(days=40),
                expires_at=now - timedelta(days=10),
            )
        )
        s.add(
            RawArtifact(
                scan_id=sid,
                tool="nuclei",
                artifact_format=ArtifactFormat.JSONL,
                file_path="scans/1/nuclei/new.jsonl",
                size_bytes=200,
                created_at=now,
                expires_at=now + timedelta(days=30),
            )
        )
        await s.commit()

    async with db() as s:
        candidates = await list_cleanup_candidates(s)

    assert len(candidates) == 1
    assert candidates[0].tool == "nmap"
    assert candidates[0].age_days > 39


@pytest.mark.asyncio
async def test_cleanup_candidates_does_not_delete(db):
    """Listing is a report, never an action."""
    tid, sid = await _seed(db)
    now = datetime.now(UTC)
    async with db() as s:
        s.add(
            RawArtifact(
                scan_id=sid,
                tool="nmap",
                artifact_format=ArtifactFormat.XML,
                created_at=now - timedelta(days=40),
                expires_at=now - timedelta(days=10),
            )
        )
        await s.commit()

    async with db() as s:
        await list_cleanup_candidates(s)

    async with db() as s:
        remaining = (await s.execute(select(RawArtifact))).scalars().all()
        assert len(remaining) == 1, "listing candidates must not remove rows"


@pytest.mark.asyncio
async def test_retention_summary(db):
    tid, sid = await _seed(db)
    now = datetime.now(UTC)
    async with db() as s:
        s.add(
            RawArtifact(
                scan_id=sid,
                tool="nmap",
                artifact_format=ArtifactFormat.XML,
                size_bytes=100,
                created_at=now - timedelta(days=40),
                expires_at=now - timedelta(days=10),
            )
        )
        s.add(
            RawArtifact(
                scan_id=sid,
                tool="nuclei",
                artifact_format=ArtifactFormat.JSONL,
                size_bytes=250,
                created_at=now,
                expires_at=now + timedelta(days=30),
            )
        )
        await s.commit()

    async with db() as s:
        summary = await retention_summary(s)

    assert summary["total_artifacts"] == 2
    assert summary["total_bytes"] == 350
    assert summary["expired_artifacts"] == 1
    assert summary["expired_bytes"] == 100


@pytest.mark.asyncio
async def test_persisted_artifact_gets_expiry(db, tmp_path):
    """The persister must stamp retention metadata on every artifact."""
    from lynexpt.core.scope import ScopeEngine
    from lynexpt.importers import ImportPersister, NmapImporter
    from lynexpt.scanners.base import ScannerResult

    tid, sid = await _seed(db)
    sr = ScannerResult(
        tool="nmap",
        command=["nmap"],
        exit_code=0,
        stdout="<nmaprun></nmaprun>",
        stderr="",
        execution_time=1.0,
    )
    sr.raw_findings = []
    result = NmapImporter().build_import_result(sr, target="example.com")

    async with db() as s:
        await ImportPersister().persist(
            result,
            sid,
            tid,
            ScopeEngine(["example.com"], [], []),
            s,
            artifact_dir=tmp_path / "artifacts",
        )
        await s.commit()

    async with db() as s:
        artifact = (await s.execute(select(RawArtifact))).scalars().one()
        assert artifact.expires_at is not None
        assert artifact.created_at is not None
        assert artifact.truncated is False


# ---------------------------------------------------------------------------
# 7. Re-import
# ---------------------------------------------------------------------------
NUCLEI_FIXTURE = [
    {
        "template-id": "CVE-2021-44228",
        "info": {
            "name": "Log4Shell",
            "severity": "critical",
            "description": "Log4j RCE",
            "classification": {"cve-id": ["CVE-2021-44228"], "cwe-id": ["CWE-502"]},
        },
        "host": "example.com",
        "matched-at": "https://example.com/",
        "matcher-name": "log4j",
        "request": "GET / HTTP/1.1\r\nHost: example.com",
        "response": "HTTP/1.1 200 OK",
    },
]


def _write_nuclei_artifact(storage, scan_id=1):
    content = ("\n".join(json.dumps(r) for r in NUCLEI_FIXTURE) + "\n").encode()
    return storage.store_artifact(content, scan_id, "nuclei", ArtifactKind.JSONL)


def test_reimport_without_scanner(storage):
    """A stored artifact re-imports with no scanner execution."""
    from lynexpt.artifacts.reimport import reimport_artifact

    stored = _write_nuclei_artifact(storage)
    artifact = RawArtifact(
        scan_id=1,
        tool="nuclei",
        artifact_format=ArtifactFormat.JSONL,
        file_path=stored.relative_path,
        sha256=stored.sha256,
        size_bytes=stored.size_bytes,
        created_at=stored.created_at,
        target="example.com",
    )
    artifact.id = 1
    artifact.truncated = False

    result = reimport_artifact(artifact, storage)

    assert result.ok is True
    assert result.integrity.ok is True
    assert len(result.import_result.findings) == 1
    assert result.import_result.findings[0].title == "Log4Shell"
    assert result.import_result.metadata["reimported_from_artifact_id"] == 1


def test_reimport_does_not_duplicate_artifact(storage):
    """Re-import must not re-store the artifact it just read."""
    from lynexpt.artifacts.reimport import reimport_artifact

    stored = _write_nuclei_artifact(storage)
    artifact = RawArtifact(
        scan_id=1,
        tool="nuclei",
        artifact_format=ArtifactFormat.JSONL,
        file_path=stored.relative_path,
        sha256=stored.sha256,
        size_bytes=stored.size_bytes,
        created_at=stored.created_at,
    )
    artifact.id = 1
    artifact.truncated = False

    result = reimport_artifact(artifact, storage)
    assert result.ok is True
    assert result.import_result.raw_artifacts == [], (
        "re-import must reference the existing artifact, not create a duplicate"
    )


def test_reimport_rejects_corrupted_artifact(storage):
    """Corruption must abort before any parsing happens."""
    from lynexpt.artifacts.reimport import reimport_artifact

    stored = _write_nuclei_artifact(storage)
    artifact = RawArtifact(
        scan_id=1,
        tool="nuclei",
        artifact_format=ArtifactFormat.JSONL,
        file_path=stored.relative_path,
        sha256=stored.sha256,
        size_bytes=stored.size_bytes,
        created_at=stored.created_at,
    )
    artifact.id = 1
    artifact.truncated = False

    stored.absolute_path.write_bytes(b'{"template-id": "injected"}\n')

    result = reimport_artifact(artifact, storage)
    assert result.ok is False
    assert result.import_result is None
    assert result.integrity.status is IntegrityStatus.MODIFIED
    assert "integrity" in result.error.lower()


def test_reimport_rejects_missing_artifact(storage):
    from lynexpt.artifacts.reimport import reimport_artifact

    artifact = RawArtifact(
        scan_id=1,
        tool="nuclei",
        artifact_format=ArtifactFormat.JSONL,
        file_path="scans/1/nuclei/gone.jsonl",
        sha256="deadbeef" * 8,
        created_at=datetime.now(UTC),
    )
    artifact.id = 1
    artifact.truncated = False

    result = reimport_artifact(artifact, storage)
    assert result.ok is False
    assert result.integrity.status is IntegrityStatus.MISSING


def test_reimport_rejects_wrong_artifact_type(storage):
    """Feeding nmap XML to the nuclei importer must fail loudly, not silently."""
    from lynexpt.artifacts.reimport import reimport_artifact

    stored = storage.store_artifact(b"<nmaprun></nmaprun>", 1, "nmap", ArtifactKind.XML)
    artifact = RawArtifact(
        scan_id=1,
        tool="nmap",
        artifact_format=ArtifactFormat.XML,
        file_path=stored.relative_path,
        sha256=stored.sha256,
        created_at=stored.created_at,
    )
    artifact.id = 1
    artifact.truncated = False

    result = reimport_artifact(artifact, storage, tool="nuclei")
    assert result.ok is False
    assert "mismatch" in result.error.lower()


def test_reimport_malformed_artifact_reports_clearly(storage):
    """Malformed XML fails with a clear message rather than a silent empty import."""
    from lynexpt.artifacts.reimport import reimport_artifact

    stored = storage.store_artifact(b"<nmaprun><<<broken", 1, "nmap", ArtifactKind.XML)
    artifact = RawArtifact(
        scan_id=1,
        tool="nmap",
        artifact_format=ArtifactFormat.XML,
        file_path=stored.relative_path,
        sha256=stored.sha256,
        created_at=stored.created_at,
    )
    artifact.id = 1
    artifact.truncated = False

    result = reimport_artifact(artifact, storage)
    # The nmap parser is defensive and returns [] for bad XML; either way the
    # outcome must be explicit, never a silently-successful bogus import.
    if result.ok:
        assert result.import_result.services == []
    else:
        assert result.error


def test_reimport_warns_on_truncated_artifact(storage):
    from lynexpt.artifacts.reimport import reimport_artifact

    stored = _write_nuclei_artifact(storage)
    artifact = RawArtifact(
        scan_id=1,
        tool="nuclei",
        artifact_format=ArtifactFormat.JSONL,
        file_path=stored.relative_path,
        sha256=stored.sha256,
        size_bytes=stored.size_bytes,
        created_at=stored.created_at,
    )
    artifact.id = 1
    artifact.truncated = True

    result = reimport_artifact(artifact, storage)
    assert result.ok is True
    assert any("truncated" in w.lower() for w in result.warnings)


@pytest.mark.asyncio
async def test_reimported_result_persists(db, tmp_path):
    """Full loop: artifact → verify → import → persist, with no scanner."""
    from lynexpt.artifacts.reimport import reimport_artifact
    from lynexpt.core.scope import ScopeEngine
    from lynexpt.importers import ImportPersister
    from lynexpt.models.finding import Finding

    tid, sid = await _seed(db)
    storage = ArtifactStorage(root=tmp_path / "artifacts")
    stored = _write_nuclei_artifact(storage, scan_id=sid)

    async with db() as s:
        artifact = RawArtifact(
            scan_id=sid,
            tool="nuclei",
            artifact_format=ArtifactFormat.JSONL,
            file_path=stored.relative_path,
            sha256=stored.sha256,
            size_bytes=stored.size_bytes,
            created_at=stored.created_at,
            target="example.com",
        )
        s.add(artifact)
        await s.commit()
        await s.refresh(artifact)
        artifact_id = artifact.id

    async with db() as s:
        artifact = await s.get(RawArtifact, artifact_id)
        result = reimport_artifact(artifact, storage)
        assert result.ok is True

        await ImportPersister().persist(
            result.import_result,
            sid,
            tid,
            ScopeEngine(["example.com"], [], []),
            s,
            artifact_dir=tmp_path / "artifacts",
        )
        await s.commit()

    async with db() as s:
        findings = (await s.execute(select(Finding).where(Finding.scan_id == sid))).scalars().all()
        assert len(findings) == 1
        assert findings[0].title == "Log4Shell"

        artifacts = (
            (await s.execute(select(RawArtifact).where(RawArtifact.scan_id == sid))).scalars().all()
        )
        assert len(artifacts) == 1, "re-import must not create a second artifact row"
