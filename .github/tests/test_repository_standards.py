"""Keep repository metadata, contribution routing, and packaging consistent."""

from __future__ import annotations

import re
import tomllib
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
LINKED_EMAIL = "prathameshpatil300804@gmail.com"


def project_metadata():
    return tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]


def test_community_and_governance_files_exist():
    for name in (
        ".editorconfig",
        ".github/CODEOWNERS",
        ".github/ISSUE_TEMPLATE/config.yml",
        "CITATION.cff",
        "SUPPORT.md",
        "SECURITY.md",
        "CONTRIBUTING.md",
        "CODE_OF_CONDUCT.md",
        "GOVERNANCE.md",
        "MAINTAINERS.md",
    ):
        assert (ROOT / name).is_file(), name


def test_codeowners_routes_every_path_to_the_maintainer():
    rules = [
        line.split()
        for line in (ROOT / ".github/CODEOWNERS").read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    ]
    assert ["*", "@PrathaMesh3056"] in rules
    assert all(owner == "@PrathaMesh3056" for _, owner in rules)


def test_issue_configuration_disables_blank_issues_and_routes_security_privately():
    config = yaml.safe_load(
        (ROOT / ".github/ISSUE_TEMPLATE/config.yml").read_text(encoding="utf-8")
    )
    assert config["blank_issues_enabled"] is False
    urls = [link["url"] for link in config["contact_links"]]
    assert any(url.endswith("/security/advisories/new") for url in urls)
    assert any("/discussions" in url for url in urls)


def test_citation_metadata_matches_the_package():
    citation = yaml.safe_load((ROOT / "CITATION.cff").read_text(encoding="utf-8"))
    project = project_metadata()
    assert citation["cff-version"] == "1.2.0"
    assert citation["title"] == "AgentScan"
    assert citation["version"] == project["version"]
    assert citation["license"] == project["license"]
    assert citation["repository-code"] == project["urls"]["Repository"]
    assert citation["authors"][0]["email"] == LINKED_EMAIL


def test_package_metadata_uses_the_linked_author_and_current_python():
    project = project_metadata()
    assert project["authors"][0]["email"] == LINKED_EMAIL
    assert project["maintainers"][0]["email"] == LINKED_EMAIL
    assert project["license"] == "Apache-2.0"
    assert project["license-files"] == ["LICENSE"]
    assert "Programming Language :: Python :: 3.13" in project["classifiers"]
    assert {"Changelog", "Discussions", "Security"} <= set(project["urls"])
    assert project["urls"]["Documentation"].endswith("/wiki")
    assert project["urls"]["Wiki"].endswith("/wiki")


def test_package_version_matches_module_version():
    source = (ROOT / "agentscan/__init__.py").read_text(encoding="utf-8")
    match = re.search(r'^__version__ = "([^"]+)"$', source, re.MULTILINE)
    assert match is not None
    assert match.group(1) == project_metadata()["version"]


def test_governance_documents_the_single_maintainer_limit():
    governance = (ROOT / "GOVERNANCE.md").read_text(encoding="utf-8")
    assert "single-maintainer" in governance
    assert "Required approvals on `main` are currently zero" in governance
    maintainers = (ROOT / "MAINTAINERS.md").read_text(encoding="utf-8")
    assert "@PrathaMesh3056" in maintainers
    assert "bus-factor" in maintainers


def test_dependabot_covers_python_actions_docker_and_precommit():
    config = yaml.safe_load((ROOT / ".github/dependabot.yml").read_text(encoding="utf-8"))
    ecosystems = {entry["package-ecosystem"] for entry in config["updates"]}
    assert {"uv", "github-actions", "docker", "pre-commit"} <= ecosystems


def test_dependabot_docker_updates_cover_every_dockerfile_directory_in_one_group():
    config = yaml.safe_load((ROOT / ".github/dependabot.yml").read_text(encoding="utf-8"))
    docker = next(entry for entry in config["updates"] if entry["package-ecosystem"] == "docker")
    dockerfiles = list(ROOT.glob("Dockerfile*")) + list(ROOT.glob("*/Dockerfile*"))
    expected_directories = {
        "/" if path.parent == ROOT else f"/{path.parent.relative_to(ROOT).as_posix()}"
        for path in dockerfiles
        if path.is_file()
    }
    assert expected_directories == {"/", "/evaluation"}
    assert "directory" not in docker
    assert set(docker["directories"]) == expected_directories
    assert docker["groups"]["docker-images"]["group-by"] == "dependency-name"


def test_dependabot_does_not_split_toolchain_and_runtime_upgrades():
    config = yaml.safe_load((ROOT / ".github/dependabot.yml").read_text(encoding="utf-8"))
    updates = {entry["package-ecosystem"]: entry for entry in config["updates"]}

    docker_ignore = {
        item["dependency-name"]: set(item["update-types"]) for item in updates["docker"]["ignore"]
    }
    assert docker_ignore["python"] == {
        "version-update:semver-major",
        "version-update:semver-minor",
    }

    precommit_ignore = {item["dependency-name"] for item in updates["pre-commit"]["ignore"]}
    assert {
        "https://github.com/astral-sh/ruff-pre-commit",
        "https://github.com/pre-commit/mirrors-mypy",
        "pydantic",
        "httpx",
        "types-pyyaml",
        "redis",
    } <= precommit_ignore


def test_test_fixtures_do_not_expose_scanner_visible_dependency_manifests():
    """Keep intentionally vulnerable pins out of files OSV and Scorecard install.

    Fixtures use a non-manifest suffix and are materialized under tmp_path by the
    tests that need a real requirements.txt.
    """
    fixtures = ROOT / "tests" / "fixtures"
    manifest_names = {
        "requirements.txt",
        "pyproject.toml",
        "setup.py",
        "setup.cfg",
        "Pipfile",
        "poetry.lock",
        "uv.lock",
    }
    offenders = sorted(
        path.relative_to(ROOT).as_posix()
        for path in fixtures.rglob("*")
        if path.is_file() and path.name in manifest_names
    )
    assert offenders == [], offenders


def test_llms_files_are_portable_and_link_entry_points():
    for name in ("llms.txt", "llms-full.txt"):
        text = (ROOT / name).read_text(encoding="utf-8")
        lowered = text.lower()
        assert "file:///" not in text, name
        assert "d:/prathamesh" not in lowered, name
        assert "c:\\users\\" not in lowered, name
    llms = (ROOT / "llms.txt").read_text(encoding="utf-8")
    assert "README.md" in llms
    assert "docs/START_HERE.md" in llms
