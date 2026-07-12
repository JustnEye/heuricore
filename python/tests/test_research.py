"""Tests for the pure-Python research tooling (no Rust required)."""

import math

from heuricore_research import authoring, entropy, logreg


def test_entropy_bounds():
    assert entropy.shannon_entropy(b"") == 0.0
    assert entropy.shannon_entropy(b"aaaa") == 0.0  # single symbol -> 0
    # All 256 byte values equally likely -> maximum entropy of 8 bits/byte.
    uniform = bytes(range(256))
    assert math.isclose(entropy.shannon_entropy(uniform), 8.0, rel_tol=1e-9)


def test_pe_section_entropy_rejects_non_pe():
    assert entropy.pe_section_entropy(b"not an executable") == []


def test_extract_strings():
    data = b"\x00\x01short\x00YOUR FILES HAVE BEEN ENCRYPTED\xff"
    found = authoring.extract_strings(data, min_len=6)
    assert "YOUR FILES HAVE BEEN ENCRYPTED" in found
    assert "short" not in found  # below min_len


def test_draft_rule_is_yaml_shaped():
    rule = authoring.draft_rule("Test", ["alpha", "beta"], severity="high")
    assert "name: Test" in rule
    assert "severity: high" in rule
    assert "2 of them" in rule  # majority of 2 strings


def test_logreg_separates_linearly_separable_data():
    # Feature 0 perfectly predicts the label.
    x = [[0.0, 0.1], [0.1, 0.2], [0.9, 0.1], [1.0, 0.3]]
    y = [0, 0, 1, 1]
    model = logreg.LogisticRegression(lr=0.5, epochs=2000).fit(x, y)
    assert model.predict(x) == y
    assert model.weights[0] > model.weights[1]
