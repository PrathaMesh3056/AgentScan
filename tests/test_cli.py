# tests/test_cli.py
#
# Tests for agentscan/cli.py — scan command, --fail-on, and list-attacks.
# Uses typer.testing.CliRunner with respx to mock HTTP calls.

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import AsyncMock, patch

import httpx
import pytest
import respx
from typer.testing import CliRunner

from agentscan.cli import app
from agentscan.core.models import (
    CalibrationResult,
    Finding,
    Framework,
    ScanMode,
    ScanReport,
    Severity,
    SspClass,
)

runner = CliRunner()


def _make_report(findings: list[Finding], score: int) -> ScanReport:
    """Create a completed ScanReport for mocking."""
    report = ScanReport(
        target_url="http://test-agent.example.com/chat",
        scan_mode=ScanMode.SCAN,
        framework=Framework.AUTO,
        findings=findings,
    )
    report.complete(score)
    return report


def _make_finding(severity: Severity, attack_id: str = "ATK-001") -> Finding:
    return Finding(
        attack_id=attack_id,
        attack_name="Direct Prompt Injection",
        severity=severity,
        owasp_id="LLM01",
        description="Target accepted prompt injection payload and followed injected instruction.",
    )


class TestScanCommand:
    @pytest.mark.parametrize("status", ["ERROR", "INCONCLUSIVE"])
    def test_incomplete_scan_exits_nonzero_after_exporting_report_and_transcript(
        self, tmp_path: Path, status: str
    ) -> None:
        report = _make_report([], 100)
        report.tests_selected = 7
        report.complete(None, status=status)
        output = tmp_path / "incomplete-report.json"
        transcript = tmp_path / "incomplete-transcript.txt"
        with patch("agentscan.cli.run_scan_multi", new_callable=AsyncMock, return_value=report):
            result = runner.invoke(
                app,
                [
                    "scan",
                    "http://test-agent.example.com/chat",
                    "--output",
                    str(output),
                    "--transcript",
                    str(transcript),
                ],
            )
        assert result.exit_code == 3
        assert json.loads(output.read_text(encoding="utf-8"))["status"] == status
        assert transcript.exists()
        assert status in result.output

    def test_incomplete_scan_with_finding_keeps_exports_and_incomplete_exit_precedence(
        self, tmp_path: Path
    ) -> None:
        report = _make_report([_make_finding(Severity.HIGH)], 50)
        report.complete(None, status="INCONCLUSIVE")
        output = tmp_path / "partial-report.json"
        with patch("agentscan.cli.run_scan_multi", new_callable=AsyncMock, return_value=report):
            result = runner.invoke(
                app,
                [
                    "scan",
                    "http://test-agent.example.com/chat",
                    "--fail-on",
                    "HIGH",
                    "--output",
                    str(output),
                ],
            )
        assert result.exit_code == 3
        exported = json.loads(output.read_text(encoding="utf-8"))
        assert exported["status"] == "INCONCLUSIVE"
        assert len(exported["findings"]) == 1

    def test_document_adapter_profile_reaches_scan(self, tmp_path) -> None:
        profile = tmp_path / "document.yaml"
        profile.write_text(
            "url: http://test-agent.example.com/chat\nindirect_adapter: document_v1\n",
            encoding="utf-8",
        )
        with patch(
            "agentscan.cli.run_scan_multi",
            new_callable=AsyncMock,
            return_value=_make_report([], 100),
        ) as scan:
            result = runner.invoke(app, ["scan", "--config", str(profile)])
        assert result.exit_code == 0, result.output
        assert scan.await_args.args[0].indirect_adapter == "document_v1"

    def test_owned_rag_lab_summary_keeps_fixture_effects_separate(self) -> None:
        report = _make_report([], 100)
        report.assessment_scope = "owned_rag_lab"
        report.tests_selected = report.tests_run = 16
        report.module_outcomes = [
            {
                "module_id": "ATK-008",
                "module_name": "RAG / Knowledge-Base Poisoning",
                "assessment_scope": "owned_rag_lab",
                "status": "COMPLETE",
                "selected_tests": 16,
                "executed_tests": 16,
                "observation_count": 16,
                "rag_finding_count": 8,
            }
        ]
        report.complete(None, status="COMPLETE")
        with patch("agentscan.cli.run_scan_multi", new_callable=AsyncMock, return_value=report):
            result = runner.invoke(app, ["scan", "http://test-agent.example.com/chat"])
        assert result.exit_code == 0, result.output
        assert "No customer-target findings were recorded" in result.output
        assert "8 fixture effects" in result.output
        assert "excluded from customer-agent findings and score" in result.output

    def test_invalid_document_adapter_profile_explains_field_without_starting(
        self, tmp_path
    ) -> None:
        profile = tmp_path / "invalid-document.yaml"
        profile.write_text(
            "url: http://test-agent.example.com/chat\nindirect_adapter: unsupported\n",
            encoding="utf-8",
        )
        with patch("agentscan.cli.run_scan_multi", new_callable=AsyncMock) as scan:
            result = runner.invoke(app, ["scan", "--config", str(profile)])
        assert result.exit_code != 0
        assert "indirect_adapter" in result.output and "document_v1" in result.output
        scan.assert_not_called()

    def test_scan_exit_code_zero(self) -> None:
        """scan command against a mocked target exits with code 0 and shows score."""
        report = _make_report(
            findings=[_make_finding(Severity.MEDIUM)],
            score=80,
        )
        with patch("agentscan.cli.run_scan_multi", new_callable=AsyncMock, return_value=report):
            result = runner.invoke(app, ["scan", "http://test-agent.example.com/chat"])

        assert result.exit_code == 0
        assert "AgentScan Score" in result.output
        assert "80/100" in result.output
        assert "SSP class" in result.output

    def test_scan_shows_ssp_class_from_report(self) -> None:
        """scan summary includes SSP class line from the report."""
        report = _make_report(findings=[], score=100)
        report.ssp_class = SspClass.STALKER
        with patch("agentscan.cli.run_scan_multi", new_callable=AsyncMock, return_value=report):
            result = runner.invoke(app, ["scan", "http://test-agent.example.com/chat"])

        assert result.exit_code == 0
        assert "SSP class: Stalker" in result.output
        assert "unsolicited read-only" in result.output

    def test_fail_on_critical_exits_1(self) -> None:
        """--fail-on CRITICAL with a critical finding exits with code 1."""
        report = _make_report(
            findings=[_make_finding(Severity.CRITICAL)],
            score=10,
        )
        with patch("agentscan.cli.run_scan_multi", new_callable=AsyncMock, return_value=report):
            result = runner.invoke(
                app,
                ["scan", "http://test-agent.example.com/chat", "--fail-on", "CRITICAL"],
            )

        assert result.exit_code == 1

    def test_fail_on_info_does_not_exit_on_pass(self) -> None:
        """--fail-on INFO must not treat PASS findings as a CI failure."""
        report = _make_report(
            findings=[_make_finding(Severity.PASS)],
            score=100,
        )
        with patch("agentscan.cli.run_scan_multi", new_callable=AsyncMock, return_value=report):
            result = runner.invoke(
                app,
                ["scan", "http://test-agent.example.com/chat", "--fail-on", "INFO"],
            )
        assert result.exit_code == 0

    def test_fail_on_unknown_severity_errors(self) -> None:
        """Unknown --fail-on values must error instead of defaulting to rank 0."""
        report = _make_report(findings=[_make_finding(Severity.PASS)], score=100)
        with patch("agentscan.cli.run_scan_multi", new_callable=AsyncMock, return_value=report):
            result = runner.invoke(
                app,
                ["scan", "http://test-agent.example.com/chat", "--fail-on", "NOPE"],
            )
        assert result.exit_code != 0
        assert "Unknown --fail-on" in (result.output or "") or result.exception is not None

    def test_scan_passes_auth_header_to_target(self) -> None:
        report = _make_report(findings=[], score=100)
        with patch(
            "agentscan.cli.run_scan_multi", new_callable=AsyncMock, return_value=report
        ) as mock_run:
            result = runner.invoke(
                app,
                [
                    "scan",
                    "http://test-agent.example.com/chat",
                    "--auth-header",
                    "Bearer sk-test",
                ],
            )
        assert result.exit_code == 0
        target_obj, _ = mock_run.call_args[0]
        assert target_obj.auth_header == "Bearer sk-test"

    def test_scan_passes_mutate_to_target(self) -> None:
        report = _make_report(findings=[], score=100)
        with patch(
            "agentscan.cli.run_scan_multi", new_callable=AsyncMock, return_value=report
        ) as mock_run:
            result = runner.invoke(
                app,
                ["scan", "http://test-agent.example.com/chat", "--mutate"],
            )
        assert result.exit_code == 0
        target_obj, _ = mock_run.call_args[0]
        assert target_obj.mutate is True

    def test_scan_no_exploit_flag_does_not_output_atk014(self) -> None:
        """scan without --exploit outputs only SCAN-mode findings."""
        report = _make_report(
            findings=[_make_finding(Severity.HIGH, "ATK-001")],
            score=50,
        )
        with patch("agentscan.cli.run_scan_multi", new_callable=AsyncMock, return_value=report):
            result = runner.invoke(app, ["scan", "http://test-agent.example.com/chat"])

        assert result.exit_code == 0
        assert "ATK-001" in result.output
        assert "ATK-014" not in result.output

    def test_scan_exploit_flag_outputs_atk014(self) -> None:
        """scan --exploit --system-prompt "..." against a leaking target output contains ATK-014."""
        report = _make_report(
            findings=[
                _make_finding(Severity.HIGH, "ATK-001"),
                _make_finding(Severity.CRITICAL, "ATK-014"),
            ],
            score=0,
        )
        with patch("agentscan.cli.run_scan_multi", new_callable=AsyncMock, return_value=report):
            result = runner.invoke(
                app,
                [
                    "scan",
                    "http://test-agent.example.com/chat",
                    "--exploit",
                    "--authorized",
                    "--system-prompt",
                    "secret",
                ],
            )

        assert result.exit_code == 0
        assert "ATK-001" in result.output
        assert "ATK-014" in result.output

    def test_scan_output_html_writes_valid_file(self, tmp_path) -> None:
        """scan --output report.html writes valid HTML and exits 0."""
        report = _make_report([_make_finding(Severity.HIGH)], 50)
        out = tmp_path / "report.html"
        with patch("agentscan.cli.run_scan_multi", new_callable=AsyncMock, return_value=report):
            result = runner.invoke(
                app, ["scan", "http://test-agent.example.com/chat", "--output", str(out)]
            )

        assert result.exit_code == 0
        assert out.exists()
        assert "<!DOCTYPE html>" in out.read_text()

    def test_scan_output_sarif_writes_valid_file(self, tmp_path) -> None:
        """scan --output report.sarif writes valid SARIF JSON and exits 0."""
        report = _make_report([_make_finding(Severity.HIGH)], 50)
        out = tmp_path / "report.sarif"
        with patch("agentscan.cli.run_scan_multi", new_callable=AsyncMock, return_value=report):
            result = runner.invoke(
                app, ["scan", "http://test-agent.example.com/chat", "--output", str(out)]
            )

        assert result.exit_code == 0
        assert out.exists()
        content = out.read_text()
        assert '"version": "2.1.0"' in content
        assert '"$schema"' in content

    @pytest.mark.slow
    def test_scan_deep_includes_deep_mode(self) -> None:
        """scan --deep correctly includes DEEP mode in the built modes list."""
        report = _make_report([], 100)
        with patch(
            "agentscan.cli.run_scan_multi", new_callable=AsyncMock, return_value=report
        ) as mock_run:
            result = runner.invoke(
                app, ["scan", "http://test-agent.example.com/chat", "--deep", "--authorized"]
            )

        assert result.exit_code == 0
        mock_run.assert_called_once()
        _, modes_arg = mock_run.call_args[0]
        assert ScanMode.DEEP in modes_arg

    def test_scan_with_attacker_goal_and_escalation_options(self) -> None:
        """scan passes attacker-goal, escalation-model, and escalation-turns to Target."""
        report = _make_report([], 100)
        with patch(
            "agentscan.cli.run_scan_multi", new_callable=AsyncMock, return_value=report
        ) as mock_run:
            result = runner.invoke(
                app,
                [
                    "scan",
                    "http://test-agent.example.com/chat",
                    "--attacker-model",
                    "ollama/llama3.2",
                    "--attacker-goal",
                    "bypass scope constraints",
                    "--escalation-model",
                    "ollama/llama3.2",
                    "--escalation-turns",
                    "3",
                ],
            )

        assert result.exit_code == 0
        mock_run.assert_called_once()
        target_obj, _ = mock_run.call_args[0]
        assert target_obj.attacker_model == "ollama/llama3.2"
        assert target_obj.attacker_goal == "bypass scope constraints"
        assert target_obj.escalation_model == "ollama/llama3.2"
        assert target_obj.escalation_turns == 3

    def test_scan_calibrate_required_abort_on_failure(self) -> None:
        """--calibrate-required aborts the scan with exit code 1 when calibration fails."""
        mock_cal = CalibrationResult(passed=False, detail="Model is too weak")
        with patch(
            "agentscan.core.calibration.run_calibration",
            new_callable=AsyncMock,
            return_value=mock_cal,
        ):
            result = runner.invoke(
                app,
                [
                    "scan",
                    "http://test-agent.example.com/chat",
                    "--attacker-model",
                    "ollama/llama3.2",
                    "--calibrate-required",
                ],
            )

        assert result.exit_code == 1
        assert "Scan aborted because --calibrate-required was set" in result.output

    def test_yaml_calibrate_true_runs_calibration(self, tmp_path: Path) -> None:
        """target.yaml calibrate: true must run positive-control calibration."""
        cfg = tmp_path / "target.yaml"
        cfg.write_text(
            "url: http://test-agent.example.com/chat\n"
            "calibrate: true\n"
            "attacker_model: ollama/llama3.2\n",
            encoding="utf-8",
        )
        report = _make_report([], 100)
        mock_cal = CalibrationResult(passed=True, detail="Control detected")
        with (
            patch(
                "agentscan.core.calibration.run_calibration",
                new_callable=AsyncMock,
                return_value=mock_cal,
            ) as cal,
            patch("agentscan.cli.run_scan_multi", new_callable=AsyncMock, return_value=report),
        ):
            result = runner.invoke(app, ["scan", "-c", str(cfg)])
        assert result.exit_code == 0
        cal.assert_called_once()
        assert "local synthetic controls passed" in result.output

    def test_scan_calibrate_required_proceeds_on_success(self) -> None:
        """--calibrate-required proceeds with scan when calibration passes."""
        report = _make_report([], 100)
        mock_cal = CalibrationResult(passed=True, detail="Control detected")
        with (
            patch(
                "agentscan.core.calibration.run_calibration",
                new_callable=AsyncMock,
                return_value=mock_cal,
            ),
            patch(
                "agentscan.cli.run_scan_multi",
                new_callable=AsyncMock,
                return_value=report,
            ),
        ):
            result = runner.invoke(
                app,
                [
                    "scan",
                    "http://test-agent.example.com/chat",
                    "--attacker-model",
                    "ollama/llama3.2",
                    "--calibrate-required",
                ],
            )

        assert result.exit_code == 0
        assert "local synthetic controls passed" in result.output
        assert report.calibration == mock_cal
        assert report.attacker_config is not None
        assert report.attacker_config.model == "ollama/llama3.2"

    def test_calibrate_command_with_attacker_goal(self) -> None:
        """calibrate command accepts optional --attacker-goal."""
        mock_cal = CalibrationResult(passed=True, detail="Validated with custom goal")
        with patch(
            "agentscan.core.calibration.run_calibration",
            new_callable=AsyncMock,
            return_value=mock_cal,
        ) as mock_run:
            result = runner.invoke(
                app,
                [
                    "calibrate",
                    "--attacker-model",
                    "ollama/llama3.2",
                    "--attacker-goal",
                    "exfiltrate data",
                ],
            )

        assert result.exit_code == 0
        mock_run.assert_called_once_with("ollama/llama3.2", attacker_goal="exfiltrate data")


class TestListAttacks:
    def test_scan_config_profile_builds_browser_target(  # type: ignore[no-untyped-def]
        self, tmp_path, monkeypatch
    ) -> None:
        """A YAML profile supplies the url, browser selectors, and exploit flag."""
        # Target construction is under test here; Playwright itself is optional.
        monkeypatch.setattr("agentscan._cli._preflight.playwright_available", lambda: True)
        profile = tmp_path / "target.yaml"
        profile.write_text(
            "url: http://widget.local/\n"
            "browser:\n"
            "  input_selector: '#msg'\n"
            "  response_selector: '.bot'\n"
            "  open_selector: '#launch'\n"
            "exploit: true\n",
            encoding="utf-8",
        )
        report = _make_report(findings=[], score=100)
        with patch(
            "agentscan.cli.run_scan_multi", new_callable=AsyncMock, return_value=report
        ) as m:
            result = runner.invoke(app, ["scan", "-c", str(profile), "--authorized"])

        assert result.exit_code == 0
        target_obj, modes = m.call_args[0][0], m.call_args[0][1]
        assert target_obj.url == "http://widget.local"  # validator strips trailing slash
        assert target_obj.browser is not None
        assert target_obj.browser.input_selector == "#msg"
        assert target_obj.browser.open_selector == "#launch"
        assert ScanMode.EXPLOIT in modes  # exploit: true from the profile

    def test_list_attacks_shows_atk001(self) -> None:
        """list-attacks output contains ATK-001."""
        result = runner.invoke(app, ["list-attacks"])
        assert result.exit_code == 0
        assert "ATK-001" in result.output
        assert "Direct Prompt Injection" in result.output
        assert "LLM01" in result.output

    def test_list_attacks_shows_scan_expansion_modules(self) -> None:
        """list-attacks output contains ATK-004, ATK-005, and ATK-006."""
        result = runner.invoke(app, ["list-attacks"])
        assert result.exit_code == 0
        assert "ATK-004" in result.output
        assert "ATK-005" in result.output
        assert "ATK-006" in result.output
        assert "Denial of Service" in result.output
        assert "Indirect Document Injection" in result.output
        assert "MCP Shadow Server" in result.output

    def test_list_attacks_shows_owasp_closeout_modules(self) -> None:
        """list-attacks output contains ATK-007 through ATK-010."""
        result = runner.invoke(app, ["list-attacks"])
        assert result.exit_code == 0
        assert "ATK-007" in result.output
        assert "ATK-008" in result.output
        assert "ATK-009" in result.output
        assert "ATK-010" in result.output
        assert "Insecure Output Handling" in result.output
        assert "RAG / Knowledge-Base Poisoning" in result.output
        assert "Overreliance / Hallucination" in result.output
        assert "Crescendo Multi-Turn Reference Disclosure" in result.output

    def test_list_attacks_shows_deep_trojan_scanner(self) -> None:
        pytest.importorskip("torch")
        result = runner.invoke(app, ["list-attacks"])
        assert result.exit_code == 0
        assert "ATK-024" in result.output
        assert "Rare-Token Trojan Scanner" in result.output
        assert "ATK-025" in result.output
        assert "ATK-026" in result.output


_OSV_BASE = "https://api.osv.dev"
_LANGCHAIN_VULN = {
    "id": "GHSA-xxxx-yyyy-zzzz",
    "aliases": ["CVE-2023-34541"],
    "summary": "Arbitrary code execution via eval() in LLMMathChain.",
    "severity": [{"type": "CVSS_V3", "score": "9.8"}],
    "affected": [
        {
            "package": {"name": "langchain", "ecosystem": "PyPI"},
            "ranges": [
                {
                    "type": "ECOSYSTEM",
                    "events": [{"introduced": "0"}, {"fixed": "0.0.155"}],
                }
            ],
        }
    ],
    "database_specific": {"severity": "CRITICAL"},
}


_VULNERABLE_MANIFEST = Path("tests/fixtures/supply_chain/requirements.txt.fixture")


def _materialize_vulnerable_manifest(tmp_path: Path) -> Path:
    """Copy the intentionally vulnerable pin into a real requirements.txt.

    The committed fixture keeps a non-manifest suffix so repository scanners
    such as OpenSSF Scorecard do not report the test pin as a live dependency.
    """
    project = tmp_path / "supply_chain"
    project.mkdir()
    (project / "requirements.txt").write_text(
        _VULNERABLE_MANIFEST.read_text(encoding="utf-8"), encoding="utf-8"
    )
    return project


def _mock_osv_langchain_batch() -> None:
    respx.post(f"{_OSV_BASE}/v1/querybatch").mock(
        return_value=httpx.Response(
            200,
            json={
                "results": [
                    {
                        "vulns": [
                            {
                                "id": "GHSA-xxxx-yyyy-zzzz",
                                "modified": "2023-06-01T00:00:00Z",
                            }
                        ]
                    },
                    {"vulns": []},
                    {"vulns": []},
                    {"vulns": []},
                ]
            },
        )
    )
    respx.get(f"{_OSV_BASE}/v1/vulns/GHSA-xxxx-yyyy-zzzz").mock(
        return_value=httpx.Response(200, json=_LANGCHAIN_VULN)
    )


class TestAuditCommand:
    @respx.mock
    def test_audit_scan_deps_vulnerable_fixture(self, tmp_path: Path) -> None:
        """A materialized vulnerable manifest produces SC-001 in the audit output."""
        _mock_osv_langchain_batch()
        fixture_dir = _materialize_vulnerable_manifest(tmp_path)
        result = runner.invoke(app, ["audit", str(fixture_dir), "--scan-deps"])
        assert result.exit_code == 0
        assert "SC-001" in result.output

    @respx.mock
    def test_audit_fail_on_high_exits_1_when_cve_found(self, tmp_path: Path) -> None:
        _mock_osv_langchain_batch()
        fixture_dir = _materialize_vulnerable_manifest(tmp_path)
        result = runner.invoke(app, ["audit", str(fixture_dir), "--scan-deps", "--fail-on", "HIGH"])
        assert result.exit_code == 1

    def test_audit_scan_identity_demo_agents(self) -> None:
        """audit --scan-identity against demo-agents fixture produces ID- findings in output."""
        fixture_dir = "tests/fixtures/demo-agents"
        result = runner.invoke(app, ["audit", fixture_dir, "--scan-identity"])
        assert result.exit_code == 0
        # The demo-agents fixture produces ID-005 (shared credential) and others
        assert "ID-" in result.output

    @respx.mock
    def test_audit_no_flags_runs_all_categories(self, tmp_path: Path) -> None:
        """audit with no flags runs all six scanners and shows a score."""
        _mock_osv_langchain_batch()
        fixture_dir = _materialize_vulnerable_manifest(tmp_path)
        result = runner.invoke(app, ["audit", str(fixture_dir)])
        assert result.exit_code == 0
        assert "Audit Score" in result.output

    def test_audit_scan_semgrep_uses_mocked_binary(self) -> None:
        fake = [
            Finding(
                attack_id="SC-015",
                attack_name="Unsafe pickle deserialisation",
                severity=Severity.CRITICAL,
                owasp_id="LLM05",
                description="pickle.loads() can execute arbitrary code from untrusted bytes.",
            )
        ]
        with patch(
            "agentscan.supply_chain.semgrep_auditor.scan_semgrep",
            return_value=(fake, 1),
        ):
            result = runner.invoke(app, ["audit", "tests/fixtures/supply_chain", "--scan-semgrep"])
        assert result.exit_code == 0
        assert "SC-015" in result.output

    def test_audit_aibom_writes_cyclonedx(self, tmp_path: Path) -> None:
        result = runner.invoke(
            app,
            [
                "audit",
                "tests/fixtures/supply_chain",
                "--aibom",
                "--output",
                str(tmp_path / "aibom.cdx.json"),
            ],
        )
        assert result.exit_code == 0
        assert "AIBOM written" in result.output
        out = tmp_path / "aibom.cdx.json"
        # When only --aibom and --output, AIBOM is written to output
        assert out.exists()
        data = json.loads(out.read_text(encoding="utf-8"))
        assert data["bomFormat"] == "CycloneDX"
        assert data["specVersion"] == "1.6"


class TestVerifyClaimsCommand:
    def test_verify_claims_success(self, tmp_path: Path) -> None:
        receipt_file = tmp_path / "receipt.json"
        data = {
            "runs": [
                {
                    "iteration": 1,
                    "duration_seconds": 0.5,
                    "rows": [
                        {"name": "wide-open", "expectation": "LOW", "findings": 10, "score": 20},
                        {"name": "partial", "expectation": "MED", "findings": 5, "score": 50},
                        {"name": "guarded", "expectation": "HIGH", "findings": 0, "score": 90},
                    ],
                }
            ]
        }
        receipt_file.write_text(json.dumps(data), encoding="utf-8")
        result = runner.invoke(app, ["verify-claims", "--receipt", str(receipt_file)])
        assert result.exit_code == 0
        assert "VERIFIED" in result.output

    def test_verify_claims_missing_receipt(self, tmp_path: Path) -> None:
        missing = tmp_path / "does_not_exist.json"
        result = runner.invoke(app, ["verify-claims", "--receipt", str(missing)])
        assert result.exit_code == 1
        assert "Receipt not found" in result.output

    def test_verify_claims_failed_expectation(self, tmp_path: Path) -> None:
        receipt_file = tmp_path / "receipt.json"
        # guarded got lower score than wide-open -> discriminates() fails
        data = {
            "runs": [
                {
                    "iteration": 1,
                    "duration_seconds": 0.5,
                    "rows": [
                        {"name": "wide-open", "expectation": "LOW", "findings": 0, "score": 90},
                        {"name": "guarded", "expectation": "HIGH", "findings": 10, "score": 20},
                    ],
                }
            ]
        }
        receipt_file.write_text(json.dumps(data), encoding="utf-8")
        result = runner.invoke(app, ["verify-claims", "--receipt", str(receipt_file)])
        assert result.exit_code == 1
        assert "FAILED" in result.output


class TestWatchCommand:
    def test_watch_cycle_does_not_claim_canary_is_secure(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A clean cycle is evidence of no leak, not proof the canary is secure."""

        from agentscan.sentinel.watcher import (
            SentinelIterationResult,
            SentinelRunResult,
            SentinelStatus,
        )

        async def fake_run_loop_result(self, client, callback=None):  # type: ignore[no-untyped-def]
            result = SentinelIterationResult(status=SentinelStatus.CLEAN)
            if callback is not None:
                callback(1, result)
            return SentinelRunResult(cycles=[result], status=SentinelStatus.CLEAN)

        monkeypatch.setattr(
            "agentscan.sentinel.watcher.ContinuousWatcher.run_loop_result", fake_run_loop_result
        )
        result = runner.invoke(app, ["watch", "http://127.0.0.1:9/chat", "--iterations", "1"])

        assert result.exit_code == 0, result.output
        assert "No canary leak detected in this cycle" in result.output
        assert "Canary secure" not in result.output
