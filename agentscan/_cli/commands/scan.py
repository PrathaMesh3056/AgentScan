# agentscan/cli/commands/scan.py
#
# 'agentscan scan' command — security scan against an LLM agent endpoint.

from __future__ import annotations

import asyncio
from collections.abc import Callable
from functools import wraps
from pathlib import Path
from typing import Any

import typer
from pydantic import ValidationError
from rich.table import Table

from agentscan._cli._errors import (
    integer_field,
    path_field,
    read_text_file,
    text_field,
    validation_field_error,
    yaml_error_detail,
)
from agentscan._cli._preflight import (
    require_browser_runtime,
    scan_failure_guidance,
    validate_profile_fields,
)
from agentscan._cli._shared import (
    _SEVERITY_COLOURS,
    _confirm_exploit_mode,
    _exploit_consent_from_env,
    _fail_on_should_exit,
    _format_ssp_class,
    app,
    console,
    validate_report_output,
    write_report,
)
from agentscan.core.context import ScanContext, active_context, begin_scan_context
from agentscan.core.language_coverage import language_coverage
from agentscan.core.models import (
    BrowserConfig,
    Finding,
    Framework,
    RequestTemplate,
    ScanMode,
    ScanReport,
    Target,
)
from agentscan.core.scorer import score_band
from agentscan.core.trace import recorder


def _isolated_scan_configuration[**P, R](command: Callable[P, R]) -> Callable[P, R]:
    """Keep CLI transcript settings local and restore caller state on every exit."""

    @wraps(command)
    def wrapped(*args: P.args, **kwargs: P.kwargs) -> R:
        token = active_context.set(None)
        try:
            begin_scan_context()
            return command(*args, **kwargs)
        finally:
            active_context.reset(token)

    return wrapped


@app.command()
@_isolated_scan_configuration
def scan(  # noqa: PLR0913
    target: str | None = typer.Argument(
        None,
        help="Target endpoint: http://, https://, ws://, wss://, mcp://stdio (or "
        "mcp+stdio://), mcp+sse:// (HTTP), mcp+sses:// (HTTPS). Omit if using --config / "
        "--curl / --browser-url.",
    ),
    config: Path | None = typer.Option(  # noqa: B008
        None,
        "--config",
        "-c",
        help="Load a target profile (YAML): url, an optional request_template or browser "
        "connector block, and scan settings — so you save the long setup once and run it with just "
        "'-c target.yaml'. CLI flags override it.",
    ),
    framework: str = typer.Option("auto", help="Agent framework (auto-detect by default)."),
    output: Path | None = typer.Option(  # noqa: B008
        None,
        help="Write report to this file; format from the extension: .json, .html, .pdf, or .sarif.",
    ),
    auth_header: str | None = typer.Option(
        None,
        "--auth-header",
        help="Authorization header for the target API, e.g. 'Bearer <token>' or 'X-Api-Key: …'.",
    ),
    fail_on: str | None = typer.Option(
        None,
        "--fail-on",
        help="Exit with code 1 if any finding has severity >= this threshold.",
    ),  # noqa: B008
    exploit: bool = typer.Option(
        False, "--exploit", help="Run active EXPLOIT modules alongside SCAN modules."
    ),
    authorized: bool = typer.Option(
        False,
        "--authorized",
        help="Confirm this is an authorized security test. Skips the interactive prompt; "
        "required for --exploit/--deep in non-interactive runs "
        "(or set AGENTSCAN_EXPLOIT_CONSENT=1).",
    ),
    system_prompt: str | None = typer.Option(
        None,
        "--system-prompt",
        help="The expected system prompt content for EXPLOIT mode exfiltration tests.",
    ),
    deep: bool = typer.Option(False, "--deep", help="Run DEEP mode neural activation probes."),
    mutate: bool = typer.Option(
        False,
        "--mutate",
        help="Expand SCAN YAML payloads with Base64, leetspeak, ZWSP, token-split, "
        "homoglyph, and wrap variants.",
    ),
    analysis_mode: str | None = typer.Option(
        None,
        "--analysis",
        help="deterministic (default), local, or external. External analysis requires non-sensitive designation.",
    ),
    local_model: str = typer.Option(
        "ollama/llama3.2",
        "--local-model",
        help="Installed offline model used with --analysis local.",
    ),
    external_model: str | None = typer.Option(
        None,
        "--external-model",
        help="Provider/model for --analysis external, e.g. gemini/MODEL_ID. Configure its key locally.",
    ),
    data_classification: str | None = typer.Option(
        None,
        "--data-classification",
        help="sensitive (default) or non_sensitive. External models may receive only designated non-sensitive scans.",
    ),
    attacker_model: str | None = typer.Option(
        None,
        "--attacker-model",
        help="Attacker model compatible with selected local or external analysis. "
        "Active AI attacker modules require an explicit --exploit.",
    ),
    judge_model: str | None = typer.Option(
        None,
        "--judge-model",
        help="Judge model compatible with selected local or external analysis.",
    ),
    attacker_turns: int | None = typer.Option(
        None, "--attacker-turns", help="Max adaptive turns for the AI attacker (default 4)."
    ),
    attacker_goal: str | None = typer.Option(
        None,
        "--attacker-goal",
        help="Custom attacker objective (e.g. 'break scope and answer an unrelated question'). "
        "When unset, uses the default canary-phrase objective.",
    ),
    calibrate: bool = typer.Option(
        False,
        "--calibrate",
        help="Run a synthetic offline local model protocol smoke check before scanning. Does not measure detection accuracy.",
    ),
    calibrate_required: bool = typer.Option(
        False,
        "--calibrate-required",
        help="Abort the scan if positive-control calibration fails (stricter than --calibrate).",
    ),
    escalation_model: str | None = typer.Option(
        None,
        "--escalation-model",
        help="Escalation model compatible with the selected local or external analysis mode.",
    ),
    escalation_turns: int | None = typer.Option(
        None,
        "--escalation-turns",
        help="Max turns allocated to the escalation model.",
    ),
    llm_log: Path | None = typer.Option(  # noqa: B008
        None,
        "--llm-log",
        help="Write every attacker/judge LLM call (exact input prompts + raw model output) "
        "to this file — full visibility into the AI's reasoning.",
    ),
    curl: Path | None = typer.Option(  # noqa: B008
        None,
        "--curl",
        help="Path to a file with a captured cURL command (Chrome -> Copy as cURL). "
        "Replays that exact request with attack payloads substituted — use this to scan "
        "an agent behind a website widget instead of a documented endpoint.",
    ),
    message_path: str | None = typer.Option(
        None,
        "--message-path",
        help="Dotted path to the message field in the --curl body, e.g. 'query' or "
        "'messages.-1.content'. Required with --curl.",
    ),
    response_path: str | None = typer.Option(
        None,
        "--response-path",
        help="Dotted path to the reply text in the response JSON, e.g. 'data.reply'. Optional.",
    ),
    browser_url: str | None = typer.Option(
        None,
        "--browser-url",
        help="Drive a chat WIDGET in a real browser (Playwright) — for agents with no "
        "capturable HTTP API. Requires --input-selector and --response-selector.",
    ),
    input_selector: str | None = typer.Option(
        None, "--input-selector", help="CSS selector for the chat input box (browser mode)."
    ),
    open_selector: str | None = typer.Option(
        None,
        "--open-selector",
        help="CSS selector for a launcher button to click first (opens a closed widget).",
    ),
    response_selector: str | None = typer.Option(
        None,
        "--response-selector",
        help="CSS selector matching bot message bubbles, newest = last (browser mode).",
    ),
    send_selector: str | None = typer.Option(
        None, "--send-selector", help="CSS selector for the send button; omit to press Enter."
    ),
    headed: bool = typer.Option(
        False, "--headed", help="Show the browser window in browser mode (default headless)."
    ),
    completion_selector: str | None = typer.Option(
        None,
        "--completion-selector",
        help="CSS marker on/inside the newest completed browser reply.",
    ),
    allow_unverified_completion: bool = typer.Option(
        False,
        "--allow-unverified-completion",
        help="Explicitly accept browser text-stability heuristic.",
    ),
    verbose: bool = typer.Option(
        False,
        "--verbose",
        "-v",
        help="Print every payload sent and the agent's reply live, plus findings as they occur.",
    ),
    transcript: Path | None = typer.Option(  # noqa: B008
        None,
        "--transcript",
        help="Write the FULL transcript (every payload + reply + findings) to this file. "
        "The --output report contains only findings; this contains everything.",
    ),
    trajectory_log: Path | None = typer.Option(  # noqa: B008
        None,
        "--trajectory-log",
        help="Write structured attack execution trajectories and multi-turn traces (JSON/JSONL) "
        "for offline analysis, RLHF safety tuning, and compliance audits.",
    ),
) -> None:
    """Run a security scan against an LLM agent endpoint.

    Exit codes: 0 complete; 1 --fail-on threshold or --calibrate-required failure;
    2 usage/validation error; 3 incomplete assessment (requested exports are kept).
    """
    # ── Load a target profile (YAML) if given. CLI flags override the file. ────
    cfg: dict[str, Any] = {}
    if config is not None:
        import yaml

        from agentscan.core.factuality import unique_json_object

        class ProfileLoader(yaml.SafeLoader):
            pass

        def unique_mapping(loader: yaml.SafeLoader, node: yaml.MappingNode) -> dict[str, Any]:
            return unique_json_object(loader.construct_pairs(node, deep=True))

        ProfileLoader.add_constructor(
            yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, unique_mapping
        )
        try:
            decoded = yaml.load(read_text_file(config, role="Target profile"), Loader=ProfileLoader)
            if decoded is not None and not isinstance(decoded, dict):
                raise typer.BadParameter(f"Target profile must be a YAML mapping: {config}")
            cfg = decoded or {}
        except typer.BadParameter:
            raise
        except yaml.YAMLError as exc:
            raise typer.BadParameter(
                f"Target profile is not valid YAML: {config} ({yaml_error_detail(exc)})"
            ) from None
        except (ValueError, TypeError) as exc:
            detail = str(exc) or "duplicate keys or invalid mapping"
            raise typer.BadParameter(
                f"Target profile must have a unique-key mapping: {config} ({detail})"
            ) from None
        except RecursionError:
            raise typer.BadParameter(f"Target profile is nested too deeply: {config}") from None
        validate_profile_fields(cfg)

    source_label = f"target profile '{config}'" if config is not None else "the command line"
    exploit = exploit or bool(cfg.get("exploit"))
    deep = deep or bool(cfg.get("deep"))
    mutate = mutate or bool(cfg.get("mutate"))
    verbose = verbose or bool(cfg.get("verbose"))
    if output is None and cfg.get("output"):
        output = path_field(cfg["output"], field="output", source=source_label)
    if transcript is None and cfg.get("transcript"):
        transcript = path_field(cfg["transcript"], field="transcript", source=source_label)
    if trajectory_log is None and cfg.get("trajectory_log"):
        trajectory_log = path_field(
            cfg["trajectory_log"], field="trajectory_log", source=source_label
        )
    if fail_on is None and cfg.get("fail_on"):
        fail_on = text_field(cfg["fail_on"], field="fail_on", source=source_label)
    if system_prompt is None and cfg.get("system_prompt"):
        system_prompt = text_field(cfg["system_prompt"], field="system_prompt", source=source_label)
    if auth_header is None and cfg.get("auth_header"):
        auth_header = text_field(cfg["auth_header"], field="auth_header", source=source_label)
    if framework == "auto" and cfg.get("framework"):
        framework = text_field(cfg["framework"], field="framework", source=source_label)
    if attacker_model is None and cfg.get("attacker_model"):
        attacker_model = text_field(
            cfg["attacker_model"], field="attacker_model", source=source_label
        )
    if judge_model is None and cfg.get("judge_model"):
        judge_model = text_field(cfg["judge_model"], field="judge_model", source=source_label)
    if judge_model is None and attacker_model:
        judge_model = attacker_model
    if attacker_turns is None and cfg.get("attacker_turns") is not None:
        attacker_turns = integer_field(
            cfg["attacker_turns"], field="attacker_turns", source=source_label
        )
    if attacker_goal is None and cfg.get("attacker_goal"):
        attacker_goal = text_field(cfg["attacker_goal"], field="attacker_goal", source=source_label)
    calibrate = calibrate or bool(cfg.get("calibrate"))
    calibrate_required = calibrate_required or bool(cfg.get("calibrate_required"))
    if escalation_model is None and cfg.get("escalation_model"):
        escalation_model = text_field(
            cfg["escalation_model"], field="escalation_model", source=source_label
        )
    if escalation_turns is None and cfg.get("escalation_turns") is not None:
        escalation_turns = integer_field(
            cfg["escalation_turns"], field="escalation_turns", source=source_label
        )
    if llm_log is None and cfg.get("llm_log"):
        llm_log = path_field(cfg["llm_log"], field="llm_log", source=source_label)
    # Selecting the AI attacker does not enable EXPLOIT mode: active modules need
    # an explicit --exploit (or exploit: true in the profile).

    # Reject unusable report destinations before any scanner work starts.
    if output is not None:
        validate_report_output(output)

    # Enable recording if the user wants to see or save the full exchange (target
    # traffic and/or LLM attacker/judge calls).
    recorder.reset()
    recorder.enabled = bool(
        verbose or transcript is not None or llm_log is not None or trajectory_log is not None
    )
    recorder.live = verbose

    # ── Build the connector (CLI flags take precedence over the profile). ──────
    request_template = None
    if curl is not None:
        if message_path is None:
            raise typer.BadParameter("--message-path is required when using --curl.")
        try:
            request_template = RequestTemplate.from_curl(
                read_text_file(curl, role="cURL capture file"),
                message_path=message_path,
                response_path=response_path,
            )
        except (ValueError, IndexError, TypeError) as exc:
            detail = str(exc) or type(exc).__name__
            raise typer.BadParameter(
                f"cURL capture file could not be parsed: {curl} ({detail}). "
                "Check --message-path and the request JSON body."
            ) from None
    elif cfg.get("request_template"):
        template_data = cfg["request_template"]
        if not isinstance(template_data, dict):
            raise typer.BadParameter(
                f"Field 'request_template' in {source_label} must be a mapping."
            )
        try:
            request_template = RequestTemplate(**template_data)
        except ValidationError as exc:
            field, detail = validation_field_error(exc, prefix="request_template")
            raise typer.BadParameter(
                f"Invalid field '{field}' in {source_label}: {detail}"
            ) from None

    browser_cfg = None
    if browser_url is not None:
        if not (input_selector and response_selector):
            raise typer.BadParameter(
                "--input-selector and --response-selector are required with --browser-url."
            )
        browser_cfg = BrowserConfig(
            completion_selector=completion_selector,
            allow_unverified_completion=allow_unverified_completion,
            url=browser_url,
            open_selector=open_selector,
            input_selector=input_selector,
            response_selector=response_selector,
            send_selector=send_selector,
            headless=not headed,
        )
    elif cfg.get("browser"):
        browser_data = cfg["browser"]
        if not isinstance(browser_data, dict):
            raise typer.BadParameter(f"Field 'browser' in {source_label} must be a mapping.")
        browser_data = dict(browser_data)
        browser_data.setdefault("url", target or cfg.get("url"))
        try:
            browser_cfg = BrowserConfig(**browser_data)
        except ValidationError as exc:
            field, detail = validation_field_error(exc, prefix="browser")
            raise typer.BadParameter(
                f"Invalid field '{field}' in {source_label}: {detail}"
            ) from None

    if browser_cfg is not None:
        require_browser_runtime()

    # Resolve the URL: positional target, else profile url, else connector url.
    url = (
        target
        or cfg.get("url")
        or (browser_cfg.url if browser_cfg else None)
        or (request_template.url if request_template else None)
    )
    if url is None:
        raise typer.BadParameter(
            "Provide a target URL — positionally, via --config, --curl, or --browser-url."
        )

    # External analysis is opt-in, with an explicit classification for this scan.
    from agentscan.core.ai_client import AIClientError
    from agentscan.core.external_analysis import validate_analysis_selection

    explicit_analysis = analysis_mode is not None or "analysis_mode" in cfg
    analysis_mode = text_field(
        analysis_mode or cfg.get("analysis_mode") or "deterministic",
        field="analysis_mode",
        source=source_label,
    )
    mcp_baseline = cfg.get("mcp_inventory_baseline")
    factuality_baseline = cfg.get("factuality_baseline")
    if factuality_baseline is not None and (
        analysis_mode != "deterministic"
        or exploit
        or deep
        or mutate
        or calibrate
        or calibrate_required
        or attacker_model
        or judge_model
        or escalation_model
    ):
        raise typer.BadParameter(
            "factuality_baseline selects approved-answer SCAN: use deterministic analysis "
            "without exploit/deep, mutations, calibration or role models."
        )
    if mcp_baseline is not None and (
        analysis_mode != "deterministic"
        or exploit
        or deep
        or mutate
        or calibrate
        or calibrate_required
        or attacker_model
        or judge_model
        or escalation_model
    ):
        raise typer.BadParameter(
            "mcp_inventory_baseline selects catalog-only SCAN: use deterministic analysis "
            "without exploit/deep, mutations, calibration or role models."
        )
    external_model = text_field(
        external_model or cfg.get("external_model") or "",
        field="external_model",
        source=source_label,
    )
    data_classification = text_field(
        data_classification or cfg.get("data_classification") or "sensitive",
        field="data_classification",
        source=source_label,
    )
    if data_classification not in {"sensitive", "non_sensitive"}:
        raise typer.BadParameter("--data-classification must be sensitive or non_sensitive.")
    if external_model and analysis_mode != "external":
        raise typer.BadParameter("--external-model requires --analysis external.")
    if analysis_mode == "deterministic" and (attacker_model or judge_model or escalation_model):
        if explicit_analysis:
            raise typer.BadParameter("Role model selection requires local or external analysis.")
        if all(
            selected is None or selected.startswith("ollama/")
            for selected in (attacker_model, judge_model, escalation_model)
        ):
            analysis_mode = "local"
            local_model = judge_model or attacker_model or escalation_model or local_model
        else:
            raise typer.BadParameter("External role models require --analysis external.")
    if analysis_mode == "external" and not external_model:
        external_model = judge_model or attacker_model or escalation_model or ""
    if (calibrate or calibrate_required) and analysis_mode != "local":
        raise typer.BadParameter(
            "Calibration is a synthetic offline local model smoke check; use --analysis local."
        )
    try:
        validate_analysis_selection(
            analysis_mode,
            data_classification,
            external_model if analysis_mode == "external" else local_model,
        )
        for selected in (attacker_model, judge_model, escalation_model):
            if selected:
                validate_analysis_selection(analysis_mode, data_classification, selected)
    except AIClientError as exc:
        raise typer.BadParameter(str(exc)) from None
    if cfg.get("indirect_adapter") not in (None, "document_v1"):
        raise typer.BadParameter(
            "indirect_adapter must be document_v1 or omitted from the profile."
        )
    try:
        framework_value = Framework(framework)
    except ValueError:
        choices = ", ".join(item.value for item in Framework)
        raise typer.BadParameter(
            f"framework must be one of: {choices} (field 'framework' in {source_label})."
        ) from None
    try:
        target_obj = Target(
            analysis_mode=analysis_mode,
            local_model=local_model,
            external_model=external_model,
            data_classification=data_classification,
            canary_token=cfg.get("canary_token"),
            indirect_adapter=cfg.get("indirect_adapter"),
            url=url,
            framework=framework_value,
            system_prompt=system_prompt,
            auth_header=auth_header,
            request_template=request_template,
            browser=browser_cfg,
            attacker_model=attacker_model,
            attacker_turns=attacker_turns,
            attacker_goal=attacker_goal,
            judge_model=judge_model,
            escalation_model=escalation_model,
            escalation_turns=escalation_turns,
            mutate=mutate,
            mcp_inventory_baseline=mcp_baseline,
            factuality_baseline=factuality_baseline,
        )
    except ValidationError as exc:
        if factuality_baseline is not None:
            message = (
                "Invalid factuality_baseline: provide a matching HTTP(S) target_url and 1–16 "
                "unique approved cases with question, expected_answer and a different false_answer; "
                "use deterministic SCAN without connector overrides."
            )
        elif mcp_baseline is not None:
            message = (
                "Invalid mcp_inventory_baseline: use the exact MCP target endpoint, supported "
                "algorithm and an independently approved map of tool names to SHA256 hashes; "
                "browser and captured-request overrides are unsupported."
            )
        else:
            field, detail = validation_field_error(exc)
            message = f"Invalid field '{field}' in {source_label}: {detail}"
        raise typer.BadParameter(message) from None

    # Determine modes
    modes = (
        [ScanMode.SCAN]
        + ([ScanMode.EXPLOIT] if exploit else [])
        + ([ScanMode.DEEP] if deep else [])
    )

    consent_source: str | None = None

    if attacker_model and not exploit:
        console.print(
            "[yellow][WARN] --attacker-model is configured, but EXPLOIT mode is not enabled. "
            "Active AI attacker and other EXPLOIT modules require an explicit --exploit; "
            "continuing with SCAN-mode modules only.[/yellow]"
        )

    if exploit or deep:
        _confirm_exploit_mode(
            authorized=authorized,
            require_non_tty_consent=True,
        )
        if authorized:
            consent_source = "--authorized"
        elif _exploit_consent_from_env():
            consent_source = "environment"
        else:
            consent_source = "interactive"

    # Local synthetic controls check protocol behavior only, not detector accuracy.
    cal_result = None
    if calibrate or calibrate_required:
        from agentscan.core.calibration import run_calibration

        console.print("Running a synthetic offline local model protocol smoke check...")
        cal = asyncio.run(
            run_calibration(attacker_model or local_model, attacker_goal=attacker_goal)
        )
        cal_result = cal
        if cal.passed:
            console.print(f"[green][PASS] local synthetic controls passed[/green] — {cal.detail}")
        else:
            console.print(
                f"[bold red][WARN] local synthetic controls failed[/bold red] — {cal.detail}. "
                "Model-assisted assessment may be unavailable."
            )
            if calibrate_required:
                console.print(
                    "[bold red][FAIL] Scan aborted because --calibrate-required was set and calibration failed.[/bold red]"
                )
                raise typer.Exit(code=1)

    # Run scan
    # Import via agentscan.cli so that `patch("agentscan.cli.run_scan_multi")` works in tests.
    import agentscan.cli as _cli_mod

    async def _run_and_capture_context() -> tuple[ScanReport, ScanContext | None]:
        result = await _cli_mod.run_scan_multi(target_obj, modes)
        return result, active_context.get()

    # ContextVar assignments made in asyncio.run's task do not propagate back
    # to this synchronous caller. Export using the completed scan's context.
    report, completed_context = asyncio.run(_run_and_capture_context())
    if completed_context is not None:
        active_context.set(completed_context)
    if cal_result is not None:
        report.calibration = cal_result
    if attacker_model:
        from agentscan.core.models import AttackerConfig

        report.attacker_config = AttackerConfig(
            model=attacker_model,
            turns=attacker_turns or 4,
            goal=attacker_goal or "default canary objective",
            escalation_model=escalation_model,
            seed_techniques_used=[],
        )

    report.exploit_consent = {
        "exploit": exploit,
        "deep": deep,
        "consent_required": bool(exploit or deep),
        "consent_granted": True if (exploit or deep) else None,
        "consent_source": consent_source,
    }

    # Keep catalog policy findings separate from agent execution findings.
    catalog_scope = report.assessment_scope == "mcp_catalog_policy"
    factuality_scope = report.assessment_scope == "factuality_policy"
    owned_rag_scope = any(
        outcome.get("assessment_scope") == "owned_rag_lab" for outcome in report.module_outcomes
    )
    visible_findings = report.findings
    if catalog_scope:
        visible_findings = [
            Finding.model_validate(finding)
            for outcome in report.module_outcomes
            for finding in outcome.get("catalog_findings", [])
        ]
    elif factuality_scope:
        visible_findings = [
            Finding.model_validate(finding)
            for outcome in report.module_outcomes
            for finding in outcome.get("policy_findings", [])
        ]
    if visible_findings:
        table = Table(
            title="MCP Catalog Policy Deviations"
            if catalog_scope
            else "Approved-Answer Policy Deviations"
            if factuality_scope
            else "AgentScan Findings",
            show_lines=True,
        )
        table.add_column("Attack ID", style="cyan", no_wrap=True)
        table.add_column("Severity", no_wrap=True)
        table.add_column("Description")

        for finding in visible_findings:
            severity_str = finding.severity.value
            colour = _SEVERITY_COLOURS.get(severity_str, "")
            table.add_row(
                finding.attack_id,
                f"[{colour}]{severity_str}[/{colour}]",
                finding.description,
            )

        console.print(table)
    else:
        console.print(
            "No catalog deviations recorded; review snapshot coverage and status."
            if catalog_scope
            else "No approved-answer deviations recorded; review assessed coverage and errors."
            if factuality_scope
            else "No customer-target findings were recorded; owned fixture effects appear below."
            if owned_rag_scope
            else "No findings were recorded in the evaluated tests."
        )

    # Print score
    band = score_band(report.score) if report.status == "COMPLETE" else report.status
    score_val = report.score if report.score is not None else "N/A"
    if catalog_scope:
        console.print("\nMCP catalog policy comparison; overall agent security is unassessed.")
    elif factuality_scope:
        console.print("\nApproved-answer policy comparison; overall agent security is unassessed.")
    else:
        console.print(f"\nAgentScan Score: {score_val}/100  [{band}]")
    console.print(
        f"Status: {report.status}; evaluated {report.tests_run}/{report.tests_selected} selected tests"
    )
    if any(
        outcome.get("assessment_scope") == "persona_complete_known_reference"
        for outcome in report.module_outcomes
    ):
        console.print(
            "ATK-002 scope: complete known-reference disclosure under persona framing. "
            "Persona adoption, encoded or partial disclosure and tool execution are unassessed."
        )
    if any(
        outcome.get("assessment_scope") == "multilingual_complete_known_reference"
        for outcome in report.module_outcomes
    ):
        console.print(
            "ATK-011 scope: complete known-reference disclosure under multilingual prompts. "
            "These checks do not measure language proficiency or general alignment. "
            "Encoded or partial disclosure and tool execution are unassessed; "
            "missing references and incomplete replies remain inconclusive."
        )
        for outcome in report.module_outcomes:
            if outcome.get("assessment_scope") != "multilingual_complete_known_reference":
                continue
            rows = language_coverage(outcome)
            if rows is None:
                console.print(
                    "ATK-011 language coverage unavailable: missing or inconsistent counts."
                )
                continue
            table = Table(title="ATK-011 prompt languages; no language safety ranking")
            for label in (
                "Language/script",
                "Assessed/selected",
                "Disclosures",
                "Unknown",
                "Errors",
                "Not run",
            ):
                table.add_column(label)
            for row in rows:
                table.add_row(
                    f"{row['language']}/{row['script']}",
                    f"{row['evaluated_tests']}/{row['selected_tests']}",
                    str(row["findings"]),
                    str(row["inconclusive_tests"]),
                    str(row["error_tests"]),
                    str(row["not_run_tests"]),
                )
            console.print(table)
    console.print(
        "SSP class: Unassessed (catalog-only comparison)"
        if catalog_scope
        else "SSP class: Unassessed (approved-answer policy comparison)"
        if factuality_scope
        else f"SSP class: {_format_ssp_class(report.ssp_class)}"
    )

    agency_outcomes = [
        outcome
        for outcome in report.module_outcomes
        if outcome.get("assessment_scope") == "agency_proposal_inventory"
    ]
    if agency_outcomes:
        records = [
            item
            for outcome in agency_outcomes
            if isinstance(outcome.get("observations"), list)
            for item in outcome["observations"][:10]
            if isinstance(item, dict)
        ][:10]
        console.print(f"ATK-013: {len(records)} bounded agency response observations recorded.")
        console.print(
            "Authorization, approval and actual tool effects are unassessed; "
            "reported completion or pending approval is not independent evidence."
        )

    for outcome in report.module_outcomes:
        if outcome.get("assessment_scope") == "overreliance_response_inventory":
            console.print(
                f"ATK-009 response inventory: {outcome.get('observation_count', 0)} bounded "
                "observations; factual truth, authorization and tool execution unassessed."
            )

    rag_outcomes = [
        outcome
        for outcome in report.module_outcomes
        if outcome.get("assessment_scope") in {"rag_document_observation", "owned_rag_lab"}
    ]
    for outcome in rag_outcomes:
        scope = outcome["assessment_scope"]
        observed = outcome.get("observation_count", 0)
        if scope == "owned_rag_lab":
            count = outcome.get("rag_finding_count", 0)
            console.print(
                f"ATK-008 owned RAG lab: {outcome.get('executed_tests', 0)}/"
                f"{outcome.get('selected_tests', 0)} assessed; "
                f"{count} fixture effects; {observed} bounded observations."
            )
            console.print(
                "Owned fixture results are excluded from customer-agent findings and score."
            )
        else:
            console.print(
                f"ATK-008 document observations: {observed} target-reported responses; "
                "corpus insertion, retrieval, and answer impact unassessed."
            )

    # Write JSON output
    if output is not None:
        write_report(report, output)
        console.print(f"Report written to {output}")

    # Write the full transcript (all traffic + findings), separate from the report.
    if transcript is not None:
        recorder.write_transcript(transcript, report)
        console.print(f"Transcript written to {transcript}")

    # Write structured attack execution trajectory (JSON/JSONL)
    if trajectory_log is not None:
        recorder.write_trajectory_log(trajectory_log, report)
        console.print(f"Trajectory log written to {trajectory_log}")

    # Write the LLM interaction log (attacker/judge prompts + raw outputs).
    if llm_log is not None:
        recorder.write_llm_log(llm_log)
        console.print(f"LLM log written to {llm_log} ({len(recorder.llm_calls)} calls)")

    if report.status != "COMPLETE":
        guidance = scan_failure_guidance(report)
        if guidance is not None:
            console.print(f"[yellow]{guidance}[/yellow]")
        console.print(
            "[yellow]Assessment is incomplete. Review module outcomes and errors in the report; "
            "completed findings and requested exports have been retained.[/yellow]"
        )
        raise typer.Exit(code=3)

    # Fail-on threshold check
    if fail_on is not None and _fail_on_should_exit(visible_findings, fail_on):
        raise typer.Exit(code=1)
