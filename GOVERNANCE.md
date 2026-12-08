# Governance

AgentScan is a small, single-maintainer open-source project. This document states
how decisions are made and what the current limits are, so contributors and users
do not infer a review structure that does not exist.

## Current model

- Maintainer: Prathamesh Patil (`@PrathaMesh3056`). See [MAINTAINERS.md](MAINTAINERS.md).
- The maintainer has final say on scope, design, releases, and security response.
- There is no independent review board, technical steering committee, or second
  release approver yet.
- Required approvals on `main` are currently zero because a second reviewer is
  not available. Changes still go through pull requests, required checks, and the
  maintainer's review.
- Release tags are protected and the `pypi` environment requires a reviewer. With
  one maintainer, that reviewer is the same person. It is a deliberate gate, not
  independent review.

## Decisions

- Small changes use lazy consensus in the issue or pull request. If no concern is
  raised and checks pass, the maintainer may merge.
- Larger changes, such as a new attack module, report-schema change, gateway policy
  change, or release-process change, should start in an issue or discussion. The
  decision is recorded in the issue, pull request, or `docs/`.
- Security fixes may be prepared privately and merged with a minimal public
  description until a coordinated disclosure date.
- A decision can be revisited when new evidence appears. Record the reason, not
  just the outcome.

## Becoming a maintainer

- There is no fixed quota. A contributor who repeatedly lands high-quality changes,
  reviews others' work, and follows the security and conduct policies may be
  invited.
- A second maintainer should receive merge access, release review, and
  security-response responsibilities. Until then, the bus factor is one.
- This file and [MAINTAINERS.md](MAINTAINERS.md) will be updated when that changes.

## Releases

- A release requires the gates in [docs/RELEASE_READINESS.md](docs/RELEASE_READINESS.md).
- No release is published while the distribution name, tag protection,
  environment protection, or artifact-integrity gates are open.
- Release notes and support statements must match the evidence in the repository.

## Conduct and security

- Code of Conduct: [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).
- Security reports: [SECURITY.md](SECURITY.md). Do not open a public issue for a
  vulnerability.
- Concerns about a maintainer decision can be raised in the issue or by email.
  There is no independent appeal body yet; this is a known limitation.
