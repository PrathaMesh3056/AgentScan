"""Keep repository metadata, contribution routing, and packaging consistent."""

from __future__ import annotations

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
