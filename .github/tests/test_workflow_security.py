"""Exercise the composite Bash boundary and inspect required release gates."""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import tomllib
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
BASH = shutil.which("bash")
if os.name == "nt":
    git_bash = Path(os.environ.get("PROGRAMFILES", "C:/Program Files")) / "Git/bin/bash.exe"
    if git_bash.exists():
        BASH = str(git_bash)


def load_yaml(path):
    # BaseLoader keeps GitHub's `on` key intact instead of YAML 1.1 boolean coercion.
    return yaml.load((ROOT / path).read_text(encoding="utf-8"), Loader=yaml.BaseLoader)


ACTION = load_yaml("action.yml")
WORKFLOWS = {path.stem: load_yaml(path) for path in (ROOT / ".github/workflows").glob("*.yml")}


def shell_run(tmp_path, *, overrides=None, script=None, executable="agentscan"):
    if BASH is None:
        pytest.fail("Bash is required for action injection regression checks.")
    log = tmp_path / "argv.bin"
    env = os.environ.copy()
    env.update(
        AGENTSCAN_ACTION_PATH=ROOT.as_posix(),
        AGENTSCAN_COMMAND="audit",
        AGENTSCAN_PATH="project with spaces",
        AGENTSCAN_TARGET_URL="http://fixture.test/chat",
        AGENTSCAN_FAIL_ON="HIGH",
        AGENTSCAN_SARIF_OUTPUT="result with spaces.sarif",
        AGENTSCAN_JSON_OUTPUT="",
        AGENTSCAN_TEST_ARGV_LOG=log.as_posix(),
        AGENTSCAN_TEST_EXIT="0",
    )
    env.update(overrides or {})
    stub = (
        f'{executable}() {{ printf "%s\\0" "$@" > "$AGENTSCAN_TEST_ARGV_LOG"; '
        'return "$AGENTSCAN_TEST_EXIT"; }\n'
        f"export -f {executable}\n"
    )
    if script is None:
        step = next(step for step in ACTION["runs"]["steps"] if step["name"] == "Execute AgentScan")
        script = step["run"]
    result = subprocess.run(
        [BASH, "--noprofile", "--norc", "-c", stub + script],
        env=env,
        cwd=tmp_path,
        capture_output=True,
        text=True,
        timeout=15,
    )
    args = log.read_bytes().decode("utf-8").rstrip("\0").split("\0") if log.exists() else None
    return result, args


@pytest.mark.parametrize(
    "value",
    [
        "path with spaces",
        "quote\" and single'quote",
        "$HOME literal dollars and ${PATH}",
        "line one\nline two",
        "-looks-like-an-option",
        "semi;colon & pipe | wildcard *",
        "$(printf harmless > action-sentinel)",
        "`printf harmless > action-sentinel`",
    ],
)
@pytest.mark.parametrize("command", ["audit", "scan"])
def test_payload_is_one_literal_positional_argument(tmp_path, value, command):
    result, args = shell_run(
        tmp_path,
        overrides={
            "AGENTSCAN_COMMAND": command,
            "AGENTSCAN_PATH": value,
            "AGENTSCAN_TARGET_URL": value,
        },
    )
    assert result.returncode == 0, result.stderr
    assert args == [
        command,
        "--fail-on",
        "HIGH",
        "--output",
        "result with spaces.sarif",
        "--",
        value,
    ]
    assert not (tmp_path / "action-sentinel").exists()


@pytest.mark.parametrize("field", ["AGENTSCAN_SARIF_OUTPUT", "AGENTSCAN_JSON_OUTPUT"])
def test_output_is_literal_even_with_shell_metacharacters(tmp_path, field):
    value = 'out "$(printf harmless > action-sentinel)"\n--fail-on LOW.json'
    result, args = shell_run(
        tmp_path,
        overrides={"AGENTSCAN_SARIF_OUTPUT": "", "AGENTSCAN_JSON_OUTPUT": "", field: value},
    )
    assert result.returncode == 0, result.stderr
    assert args[4] == value
    assert not (tmp_path / "action-sentinel").exists()


@pytest.mark.parametrize(
    "overrides",
    [
        {"AGENTSCAN_COMMAND": "invalid"},
        {"AGENTSCAN_COMMAND": "audit; printf harmless > action-sentinel"},
        {"AGENTSCAN_FAIL_ON": "HIGH; printf harmless > action-sentinel"},
        {"AGENTSCAN_FAIL_ON": "NOT_A_SEVERITY"},
        {"AGENTSCAN_PATH": ""},
        {"AGENTSCAN_COMMAND": "scan", "AGENTSCAN_TARGET_URL": ""},
    ],
)
def test_invalid_configuration_fails_without_invocation(tmp_path, overrides):
    result, args = shell_run(tmp_path, overrides=overrides)
    assert result.returncode == 2, result.stderr
    assert args is None
    assert not (tmp_path / "action-sentinel").exists()


def test_scanner_failure_propagates(tmp_path):
    result, args = shell_run(tmp_path, overrides={"AGENTSCAN_TEST_EXIT": "7"})
    assert args is not None and result.returncode == 7


def test_install_path_never_becomes_shell_source(tmp_path):
    step = next(step for step in ACTION["runs"]["steps"] if step["name"] == "Install AgentScan")
    value = 'checkout "$(printf harmless > action-sentinel)" with spaces'
    result, args = shell_run(
        tmp_path,
        script=step["run"],
        executable="uv",
        overrides={"AGENTSCAN_ACTION_PATH": value},
    )
    assert result.returncode == 0, result.stderr
    assert args == ["pip", "install", "--system", value]
    assert not (tmp_path / "action-sentinel").exists()


def test_github_expressions_are_not_embedded_in_shell_source():
    for step in ACTION["runs"]["steps"]:
        assert "${{" not in step.get("run", "")


def test_release_uses_validation_artifact_without_rebuilding():
    ci, release = WORKFLOWS["ci"], WORKFLOWS["release"]
    assert ci["jobs"]["validation"]["uses"] == release["jobs"]["validation"]["uses"]
    publish = release["jobs"]["publish"]
    assert publish["needs"] == ["validation", "verify"]
    assert publish["environment"] == "pypi"
    assert publish["permissions"] == {
        "id-token": "write",
        "contents": "write",
        "attestations": "write",
    }
    assert all("run" not in step for step in publish["steps"])
    steps = publish["steps"]
    download = next(
        step for step in steps if step.get("uses", "").startswith("actions/download-artifact@")
    )
    assert download["with"]["name"] == "agentscan-distributions-3.12"
    checkout = next(
        index
        for index, step in enumerate(steps)
        if step.get("uses", "").startswith("actions/checkout@")
    )
    # Checkout cleans untracked files, so it must not run after the artifact download.
    assert checkout < steps.index(download)


def test_release_requires_annotated_tag_matching_version_on_main():
    release = WORKFLOWS["release"]
    assert release["concurrency"] == {
        "group": "release",
        "cancel-in-progress": "false",
    }
    verify = release["jobs"]["verify"]
    assert verify["permissions"] == {"contents": "read"}
    assert all("run" not in step for step in release["jobs"]["publish"]["steps"])
    step = next(step for step in verify["steps"] if "run" in step)
    source = step["run"]
    assert "git cat-file -t" in source
    assert '"tag"' in source
    assert "^{commit}" in source
    assert "git merge-base --is-ancestor" in source
    assert "origin/main" in source
    assert "tomllib" in source
    assert "RELEASE_TAG" in step["env"]
    assert "${{" not in source


def test_every_checkout_drops_persisted_credentials():
    for name, workflow in WORKFLOWS.items():
        for job in workflow["jobs"].values():
            for step in job.get("steps", []):
                if step.get("uses", "").startswith("actions/checkout@"):
                    assert step["with"]["persist-credentials"] == "false", name


def test_release_publishes_sbom_and_provenance_attestations():
    publish = WORKFLOWS["release"]["jobs"]["publish"]
    attestations = [
        step
        for step in publish["steps"]
        if step.get("uses", "").startswith("actions/attest-build-provenance@")
    ]
    assert [step["with"]["subject-path"] for step in attestations] == [
        "dist/*",
        "agentscan.spdx.json",
    ]

    sbom = next(
        step for step in publish["steps"] if step.get("uses", "").startswith("anchore/sbom-action@")
    )
    assert sbom["with"]["format"] == "spdx-json"
    assert sbom["with"]["output-file"].endswith(".spdx.json")
    assert sbom["with"]["upload-release-assets"] == "false"
    assert sbom["with"]["dependency-snapshot"] == "false"

    release = next(step for step in publish["steps"] if step.get("name") == "Create GitHub Release")
    assert "dist/*" in release["with"]["files"]
    assert "agentscan.spdx.json" in release["with"]["files"]

    pypi = next(step for step in publish["steps"] if step.get("name") == "Publish to PyPI")
    assert pypi["with"]["attestations"] == "true"


def test_validation_gates_workflows_with_actionlint_and_distributions_with_twine():
    steps = WORKFLOWS["validate"]["jobs"]["test"]["steps"]
    actionlint = next(step for step in steps if step.get("name") == "Lint GitHub Actions workflows")
    assert "actionlint-py==1.7.12.25" in actionlint["run"]
    twine = next(
        step for step in steps if step.get("name") == "Validate distribution metadata with twine"
    )
    assert "twine==7.0.0" in twine["run"]
    assert "twine check dist/*" in twine["run"]


def test_audit_is_a_required_lock_export_gate():
    job = WORKFLOWS["validate"]["jobs"]["test"]
    audit = next(
        step for step in job["steps"] if step.get("name") == "Audit locked dependencies (required)"
    )
    source = audit["run"]
    assert "--frozen" in source and "--no-emit-project" in source
    assert "pip-audit==2.10.1" in source
    assert "--strict" in source and "--require-hashes" in source
    # The audited export includes the optional pdf extra. Pillow <= 13.0.0 is
    # affected by GHSA-rr9w-vmjp-9cg9 with no patched release yet, so that exact
    # ID is the only allowed exception. Remove it with the fixed Pillow bump.
    assert "--extra pdf" in source
    assert re.findall(r"--ignore-vuln\s+(\S+)", source) == ["GHSA-rr9w-vmjp-9cg9"]
    # Hashes make the export fully resolved, so --disable-pip can audit it
    # without pip re-resolving conflicting markers. --no-deps is redundant.
    assert "--disable-pip" in source
    assert "--no-deps" not in source
    assert "--desc" not in source
    assert "||" not in source and "continue-on-error" not in audit
    assert "continue-on-error" not in job
    assert any(
        step.get("name") == "Verify clean artifact installation profiles" for step in job["steps"]
    )


def test_gitleaks_scans_full_history_without_broad_allowlists():
    job = WORKFLOWS["validate"]["jobs"]["secrets"]
    checkout = next(
        step for step in job["steps"] if step.get("uses", "").startswith("actions/checkout@")
    )
    assert checkout["with"]["fetch-depth"] == "0"
    scan = next(step for step in job["steps"] if step.get("name") == "Scan for committed secrets")
    assert scan["uses"].startswith("gitleaks/gitleaks-action@")

    config = tomllib.loads((ROOT / ".gitleaks.toml").read_text(encoding="utf-8"))
    # gitleaks v8 accepts the singular global [allowlist] and the newer
    # [[allowlists]] array; validate the narrow intent rather than one shape.
    allowlists = config.get("allowlists")
    if allowlists is None:
        allowlists = [config["allowlist"]] if "allowlist" in config else []
    assert allowlists
    for allowlist in allowlists:
        for path in allowlist.get("paths", []):
            assert path == r"(^|/)\.env\.example$"
        assert not any(
            directory in pattern
            for pattern in allowlist.get("paths", [])
            for directory in ("tests/fixtures", "tests/test_attacks", "tests/test_e2e")
        )


@pytest.mark.parametrize("exit_code", [1, 7])
def test_audit_vulnerability_and_tool_failure_abort_step(tmp_path, exit_code):
    audit = next(
        step
        for step in WORKFLOWS["validate"]["jobs"]["test"]["steps"]
        if step.get("name") == "Audit locked dependencies (required)"
    )
    source = f"uvx() {{ return {exit_code}; }}\n" + audit["run"]
    result, _ = shell_run(
        tmp_path, script=source, executable="uv", overrides={"RUNNER_TEMP": tmp_path.as_posix()}
    )
    assert result.returncode == exit_code


def test_all_external_actions_and_uv_are_pinned():
    steps = list(ACTION["runs"]["steps"])
    for workflow in WORKFLOWS.values():
        for job in workflow["jobs"].values():
            steps.extend(job.get("steps", []))
    for step in steps:
        if "uses" in step:
            assert re.search(r"@[0-9a-f]{40}$", step["uses"]), step["uses"]
        if step.get("uses", "").startswith("astral-sh/setup-uv@"):
            assert step["with"]["version"] == "0.12.3"


@pytest.mark.parametrize(
    "path", [".github/scripts/run-action.sh", ".github/scripts/smoke-artifacts.sh"]
)
def test_bash_helpers_pass_syntax_check(path):
    assert BASH is not None
    result = subprocess.run([BASH, "-n", path], cwd=ROOT, capture_output=True, timeout=15)
    assert result.returncode == 0, result.stderr


def test_readme_action_example_pins_agent_scan_and_external_actions():
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    start = readme.index("on: [pull_request]")
    block_start = readme.rindex("```", 0, start) + 3
    block_end = readme.index("```", start)
    block = readme[block_start:block_end]
    uses = re.findall(r"^\s*uses:\s*(\S+)", block, re.MULTILINE)
    assert uses
    for action in uses:
        if action.startswith("PrathaMesh3056/AgentScan@"):
            assert re.search(r"@v\d+\.\d+\.\d+$", action), action
        else:
            assert re.search(r"@[0-9a-f]{40}$", action), action
    assert "PrathaMesh3056/AgentScan@main" not in readme
