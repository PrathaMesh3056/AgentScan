# tests/test_remediation/test_secret_retention.py
#
# QA-037: secret fields leave the DOM once used.

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]


def test_secret_fields_are_cleared_from_the_dom_once_used() -> None:
    node = shutil.which("node")
    if not node:
        pytest.skip("Node is required to exercise the dashboard secret-field reset")
    script = r"""
    const assert = require('node:assert/strict');
    const forms = require('./agentscan/ui/static/form-validation.js');
    const inputs = {
      'cert-secret-key': { value: 'x'.repeat(40) },
      'scan-canary-token': { value: 'SYNTHETIC_CANARY_REFERENCE_001' },
      'scan-target-url': { value: 'http://127.0.0.1:9/chat' }
    };
    globalThis.document = { getElementById: id => inputs[id] || null };
    assert.equal(forms.clearSecretFields('certificate'), 1);
    assert.equal(inputs['cert-secret-key'].value, '');
    assert.ok(forms.clearSecretFields('scan') >= 1);
    assert.equal(inputs['scan-canary-token'].value, '');
    assert.equal(inputs['scan-target-url'].value, 'http://127.0.0.1:9/chat');
    """
    subprocess.run(
        [node, "-e", script], cwd=ROOT, check=True, capture_output=True, text=True, timeout=20
    )


def test_dashboard_flows_clear_secret_fields_and_send_no_duplicate_secret() -> None:
    actions = (ROOT / "agentscan/ui/static/dashboard-app-actions.js").read_text(encoding="utf-8")
    renderers = (ROOT / "agentscan/ui/static/dashboard-app-renderers.js").read_text(
        encoding="utf-8"
    )

    assert "clearSecretFields('scan')" in actions
    assert "clearSecretFields('certificate')" in renderers
    assert "payload.secret = secret" not in renderers
