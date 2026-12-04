# QA-035: False assurance and status labels

- **Issue:** [AgentScan #35](https://github.com/PrathaMesh3056/AgentScan/issues/35) - `[P2] False assurance and status labels`
- **Base:** `origin/main` at `0a8354e` (`docs(qa): issue #41 documentation and claims (#58)`)
- **Branch:** `fix/qa-035-false-assurance-rework`
- **Status:** non-Sentinel slice salvaged; targeted and related suites green (see Verification)

> **Salvage note.** P1 QA-170 already replaced the Sentinel canary/leak evidence model
> (`watcherState`, `probes_run`, `probes_failed`, `last_probe_status`, alert records) in
> `agentscan/ui/routers/sentinel.py` and `dashboard-app-renderers.js`. That model is
> stronger than this issue's original `assess_canary_monitoring` / `assess_canary_leaks`
> helpers because it distinguishes `INCONCLUSIVE` and `PARTIAL COVERAGE` when probes fail.
> This branch therefore keeps P1's Sentinel router and renderer byte-identical and salvages
> only the additive non-Sentinel label work (guardrails, RBAC/identity, MCP, swarm count and
> the `watch` wording).

## Problem

The dashboard and CLI assert that controls are active, enforced, ready, or clean without
checking any evidence. Three concrete mechanisms cause this:

1. **Static labels in the dashboard shell.** `index.html` shipped `3 TEAMS READY` as literal
   markup even when no swarm preset had loaded.
2. **Fallback labels in the renderer.** `dashboard-app-renderers.js` painted `ACTIVE`,
   `ENFORCED`, `READY`, and `RBAC Enforced` from boolean-ish defaults or with no input at
   all. For example the guardrail cards showed `ACTIVE` / `ENFORCED` while
   `/api/guardrails` only *exports* YAML/JSON templates that were never deployed.
3. **Missing evidence in API payloads.** `/api/guardrails`, `/api/identity`, `/api/rbac`
   and `/api/mcp` did not carry the assessment fields needed to distinguish "checked" from
   "declared" or "exported".

This is the product-level trust problem in the issue: an operator cannot distinguish
"checked and clean" from "never checked" or "never deployed".

## Label inventory

| # | Surface | Previous label | Evidence available | New behaviour / fallback |
|---|---------|----------------|--------------------|--------------------------|
| 1 | `dashboard-app-renderers.js` LiteLLM guardrail card | `ACTIVE` | `/api/guardrails` only exports a template; no deployment receipt exists | `deployment.litellm.label`: `Exported - not deployed` when a template exists, `Not deployed` when it does not, `Unknown` when telemetry is missing |
| 2 | `dashboard-app-renderers.js` Cloudflare guardrail card | `ENFORCED` | same as #1 | `deployment.cloudflare.label` with the same fallbacks |
| 3 | `dashboard-app-renderers.js` RBAC matrix status column | `ENFORCED` | identity manifests plus role policies only prove a *declared* role; no runtime enforcement test exists | per-node `enforcement.label`: `Declared - not verified` when a role policy matches, `Not assessed` when policies are missing or the role is unmatched |
| 4 | `dashboard-app-renderers.js` target-agent card footer | `RBAC Enforced` | same as #3, via `/api/identity` | per-agent `enforcement.label` with the same fallbacks |
| 5 | `dashboard-app-renderers.js` MCP tool card | `READY` | tool metadata is registered, but no invocation/health evidence is collected per tool | `tool_status.label`: `Registered - not verified` when metadata exists, `Unknown` otherwise |
| 6 | `dashboard-app-renderers.js` MCP server status fallback | `ONLINE` when payload missing | `/api/mcp` response | fallback becomes `Unknown`; the API still reports `ONLINE` because the same process is answering |
| 7 | `index.html` swarm section badge | `3 TEAMS READY` | `/api/swarms` teams payload | `#swarm-teams-count` is filled from the payload (`N Teams Configured`) or `Teams unknown` |
| 8 | `agentscan/_cli/commands/misc.py` `watch` cycle | `Canary secure, 0 findings.` | one probe cycle returned no finding | `No canary leak detected in this cycle.` (a clean single cycle is not proof of security) |

All evaluated labels also honour the issue fallbacks `Not assessed`, `Not deployed`, and
`Unknown`; the three words are exposed as constants in `agentscan/ui/status_labels.py`.

## Superseded by P1 QA-170

These original issue rows are intentionally **not** implemented here:

- Sentinel canary card `ACTIVE` - P1 QA-170 renders the evidence-derived watcher/probe
  state and never paints a hardcoded active badge.
- Alerts & Leaks `NO RECORDED FINDING` - P1 QA-170 renders `NOT EVALUATED`,
  `INCONCLUSIVE`, `PARTIAL COVERAGE` or `NO RECORDED FINDING` from recorded probe counts.
  The literal is still present in the Sentinel block because P1 legitimately emits it
  after successful probes; it is not a hardcoded assurance claim.
- Sentinel daemon line `STANDBY - Ready to start` - P1 QA-170 owns the watcher state
  wording.

`agentscan/ui/routers/sentinel.py` and the Sentinel block of
`dashboard-app-renderers.js` are unchanged from `origin/main` on this branch.

## Deferred labels (documented, not changed)

- **Bedrock guardrail card `ENTERPRISE`** - an edition/format tag, not a status claim;
  changing it would be unrelated churn. Its deployment state is covered by #1/#2 only if the
  card is used as a status surface; it is not today.
- **`ACTIVE POLLING` in Sentinel/traffic pollers** - already derived from `running` /
  `enabled` flags in the payload.
- **`RECORDING ON` / traffic recorder** - derived from `traffic.enabled`, not a hardcoded
  claim; left unchanged.
- **`ONLINE` from `/api/mcp`** - the dashboard is served by the process that hosts the MCP
  tool registry, so the server is answering. The false part is the per-tool `READY` claim,
  addressed in #5.
- **Compliance pack statuses** - already emit `NOT_ASSESSED` when no findings were mapped
  (`agentscan/reporting/compliance_pack.py`); no change needed.
- **Scan report template** - already defaults module outcomes to `UNVERIFIED`
  (`agentscan/reporting/templates/scan_report.html.j2`); no change needed.
- **Dependency-graph `NO RECORDED FINDING` in `dashboard-app-actions.js`** - used for package
  nodes in the supply-chain graph. That surface needs its own evidence source and regression
  test, so it is out of this bounded label subset.
- **`renderMcp()` illustrative fallback tools** - when `/api/mcp` is missing entirely the
  renderer still shows four sample tool cards. They now carry the `Unknown` status label, but
  replacing the illustrative list is a layout change left for a follow-up.
- **`General Assistant` role fallback in target-agent cards** - a display default for a missing
  `declared_role`, not a status badge; flagged for follow-up rather than changed here.

## Scope

Changed files:

- `agentscan/ui/status_labels.py` (new): pure, testable label derivation for guardrails,
  MCP registration and manifest enforcement.
- `agentscan/ui/routers/reports.py`: attach `deployment` to `/api/guardrails` and
  per-node `enforcement` to `/api/rbac`.
- `agentscan/ui/routers/identity.py`: attach per-agent `enforcement` to `/api/identity`.
- `agentscan/ui/routers/mcp.py`: attach `tool_status` to `/api/mcp`.
- `agentscan/ui/static/dashboard-app-renderers.js`, `agentscan/ui/static/index.html`: render
  the evidence-derived labels above.
- `agentscan/_cli/commands/misc.py`: one `watch` message, keeping P1 QA-038's
  `run_loop_result` flow and status handling.
- `tests/test_ui_status_labels.py` (new) and a CLI regression in `tests/test_cli.py`.
- `tests/test_sentinel/test_probe_failures.py`: update the existing clean-cycle assertion
  to the new wording (P1's pass/fail semantics are unchanged).
- `docs/qa/issue-035-false-assurance.md` (this file).

Not touched: `agentscan/core/`, `agentscan/action/`, `agentscan/ui/routers/sentinel.py`,
the Sentinel block of `dashboard-app-renderers.js`, `agentscan/reporting/audit_verifier.py`,
`docs/RUNTIME_GATEWAY.md`, and the P1 issue files.

## Test plan

1. `test_guardrails_report_export_only_deployment` - `/api/guardrails` labels every template
   `Exported - not deployed`, never `ACTIVE` / `ENFORCED`; `deployment_verified` is false.
2. `test_guardrail_without_export_is_not_deployed` - the pure helper returns `Not deployed`
   for missing config.
3. `test_mcp_tools_are_registered_not_ready` and `test_mcp_without_tool_metadata_is_unknown` -
   `/api/mcp` exposes `tool_status.state == "registered"`, no `READY`; missing metadata is
   `Unknown`.
4. `test_rbac_and_identity_expose_evidence_derived_enforcement` and the two
   `test_manifest_enforcement_*` unit tests - `/api/rbac` and `/api/identity` label a matched
   role `Declared - not verified`; missing policies or an unmatched role are `Not assessed`.
5. `test_dashboard_sources_do_not_render_hardcoded_assurance_labels` - the static shell and
   the non-Sentinel renderer contain none of the removed literal badges and do consume the
   new fields. The Sentinel block is excluded because P1 QA-170 legitimately emits
   `NO RECORDED FINDING` after successful probes.
6. `TestWatchCommand::test_watch_cycle_does_not_claim_canary_is_secure` - `agentscan watch`
   prints `No canary leak detected in this cycle` and not `Canary secure`.

## Verification

| Check | Result |
|-------|--------|
| New tests (`tests/test_ui_status_labels.py`, `TestWatchCommand`) | 12 passed |
| All `tests/test_ui*.py` + `tests/test_cli.py` + `tests/test_sentinel` | 881 passed, 2 skipped |
| Ruff check (changed Python files) | clean |
| Ruff format check (changed Python files) | clean |
| `node --check` on the renderer | clean |

Only loopback/synthetic fixtures are used: `TestClient`, in-memory state, and synthetic
canary strings. No live providers, credentials, or customer data.

## Risks and mitigations

| Risk | Mitigation |
|------|-----------|
| API payload additions break consumers | Fields are additive only; existing keys (`status`, `tools`, `nodes`, `agents`) are unchanged. |
| Renderer receives an older payload (no assessment fields) | Renderer falls back to `Unknown`, never to a positive claim. |
| RBAC labels imply enforcement when a role matches | Label is explicitly `Declared - not verified`; no state is named `ENFORCED`. |
| Guardrail template presence mistaken for deployment | Label is `Exported - not deployed`; only `deployment_verified` would justify more, and AgentScan never observes deployment. |
| Sentinel parity drift | The Sentinel router and renderer block are byte-identical to `origin/main`; P1 QA-170 owns those labels. |
| Existing CLI test asserts the old wording | `tests/test_sentinel/test_probe_failures.py` now asserts the new wording while keeping P1's pass/fail and exit-code checks. |

## Review notes

- Owner reviews and merges; this branch is never force-pushed or force-merged.
- Any label that would need `agentscan/core/` or `agentscan/action/` evidence is documented
  above instead of implemented.
