from pathlib import Path
import re

from version import VERSION, get_project_metadata


ROOT = Path(__file__).resolve().parent.parent


def test_authoritative_release_version_locations_agree():
    assert VERSION == "1.0.0"
    assert get_project_metadata()["version"] == VERSION
    assert "org.opencontainers.image.version=\"1.0.0\"" in (
        ROOT / "Dockerfile"
    ).read_text(encoding="utf-8")
    assert f"Version {VERSION}" in (
        ROOT / "README.md"
    ).read_text(encoding="utf-8")


def test_public_document_inventory_is_complete():
    required = {
        "ADMINISTRATOR_GUIDE.md",
        "API_REFERENCE.md",
        "ARCHITECTURE.md",
        "BENCHMARK_CASE_STUDY.md",
        "DATASET_POLICY.md",
        "DEMO_GUIDE.md",
        "MODEL_ARTIFACT_SECURITY.md",
        "PRODUCTION_OPERATIONS.md",
        "THREAT_MODEL.md",
        "USER_GUIDE.md",
        "VERIFICATION.md",
    }
    assert required <= {path.name for path in (ROOT / "docs").glob("*.md")}


def test_local_document_links_resolve():
    documents = [ROOT / "README.md", *(ROOT / "docs").rglob("*.md")]
    broken = [
        f"{document.name} -> {target}"
        for document in documents
        for target in re.findall(r"\]\(([^)#\s]+)", document.read_text(encoding="utf-8"))
        if not target.startswith(("http://", "https://", "mailto:"))
        and not (document.parent / target).exists()
    ]
    assert broken == []
