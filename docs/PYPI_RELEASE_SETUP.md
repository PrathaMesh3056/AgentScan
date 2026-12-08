# PyPI release setup

AgentScan cannot publish until the distribution name is secured and the first
trusted-publishing run succeeds. This runbook records the exact steps. It needs
the project owner's PyPI account; the repository cannot perform them.

The current `pyproject.toml` name is `agentscan`, which belongs to an unrelated
PyPI project. The target distribution name is `agentscan-ai`. The import package,
CLI command and source directory stay `agentscan`; only the distribution name
changes.

## Already configured

- Release workflow: `.github/workflows/release.yml`, environment `pypi`.
- Annotated tag required; tag version must match `pyproject.toml`; tagged commit
  must be reachable from `main`.
- `pypi` environment requires a reviewer and only allows `v*` tags.
- Active `v*` tag ruleset blocks deletion, update and non-fast-forward moves.
- Publisher attaches a source SPDX SBOM, GitHub build-provenance attestations and
  PEP 740 attestations.
- Shared validation runs actionlint, `twine check`, the tests and the artifact
  checks before a tag can publish.

## 1. Create the pending publisher on PyPI

1. Sign in to PyPI with the project account and two-factor authentication.
2. Open **Publishing**, then **Add a new pending publisher**.
3. Enter exactly:
   - PyPI project name: `agentscan-ai`
   - Owner: `PrathaMesh3056`
   - Repository name: `AgentScan`
   - Workflow name: `release.yml`
   - Environment name: `pypi`
4. Save.

A pending publisher registers the trusted publisher for a project that does not
exist yet. PyPI creates the project on the first successful upload. Do not use a
different workflow or environment name; the identity must match exactly.

If PyPI reports that the name is unavailable, stop. Choose the fallback
(`agentscan-security`) through the same pending-publisher process and update
`pyproject.toml`, this runbook, the install docs and the release checklist
together.

## 2. Rename the distribution in one pull request

- Set `name = "agentscan-ai"` in `pyproject.toml`.
- Run `uv lock` so the root package entry in `uv.lock` matches the new name.
- Update `README.md` and `docs/AgentScan_Manual.md`: replace the name-collision
  warning with the real install command, for example
  `python -m pip install "agentscan-ai[ui]"`, and keep the source-install option.
- Keep `import agentscan`, the `agentscan` CLI, the `agentscan/` directory and
  the `AgentScan` display name unchanged. `CITATION.cff` uses the project name,
  not the distribution name.
- Run the full suite and Ruff; CI must pass before merge.

Relevant checks:

- `tests/test_docs_consistency.py` forbids installing the unrelated `agentscan`
  distribution and requires `agentscan-ai` in the README and manual.
- The artifact checker validates archive contents, not the distribution filename.
- The smoke script selects `dist/*.whl` and `dist/*.tar.gz`, so it is
  name-agnostic.

## 3. Tag and publish

1. Merge the rename and confirm `main` is green.
2. Confirm the version in `pyproject.toml` (for example `0.2.0`).
3. On the `main` merge commit, create an annotated tag and push it:

   ```bash
   git tag -a v0.2.0 -m "AgentScan 0.2.0"
   git push origin v0.2.0
   ```

4. In Actions, approve the `pypi` environment deployment when prompted. The
   read-only `verify` job must pass before publishing starts.
5. Verify the GitHub Release contains the wheel, sdist and `agentscan.spdx.json`,
   and that the provenance attestation is present.
6. Verify PyPI shows the PEP 740 attestations, then install from a clean
   environment outside the checkout:

   ```bash
   python -m venv /tmp/agentscan-check
   /tmp/agentscan-check/bin/python -m pip install "agentscan-ai[ui]"
   /tmp/agentscan-check/bin/agentscan --version
   ```

## 4. If something fails

- Do not move or delete the tag; the `v*` ruleset blocks both.
- If the upload fails before PyPI accepts any file, fix forward and publish a new
  patch tag (for example `v0.2.1`) after updating the version.
- If a broken release is published, yank it on PyPI and publish a fixed patch.
  Do not reuse the tag.
- Do not upload manually. Manual uploads bypass the validated artifact path and
  the PEP 740 attestations.

## 5. After the first release

- Update `SECURITY.md` supported versions, the release checklist, the README
  install commands and the changelog.
- Add a PyPI badge only after the project is publicly visible.
- Keep the tag ruleset and environment policy. They are ongoing release controls,
  not one-time setup.
