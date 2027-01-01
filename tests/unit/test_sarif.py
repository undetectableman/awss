"""
SARIF rule metadata: the CWE a check declares is carried into the rule (P0.1).

A check stamps the CWE ids it found on every finding; the SARIF reporter echoes those ids into the
rule's ``tags`` (an ODCS ``cwe-<id>`` taxonomy reference, never a WebVigil-invented name) and links
to each id's MITRE definition page from the rule's ``fullDescription`` and ``helpUri``. Every id
the check declared is preserved — WebVigil only ever carries a number the check itself set, and a
finding that declares no CWE still exports, just without the CWE fields.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import jsonschema

from tests.support import make_finding, make_result
from webvigil.core.findings import Finding, Severity
from webvigil.reporting.sarif import SarifReporter

_SARIF_SCHEMA = json.loads(
    (Path(__file__).parents[1] / "data" / "sarif-2.1.0.json").read_text("utf-8")
)


def _with(**update: object) -> Finding:
    """
    Args:
        **update (object): Fields of a default finding to replace.

    Returns:
        Finding: ``make_finding()`` with ``update`` applied.
    """
    return make_finding().model_copy(update=update)


def _rule(check_id: str, **update: object) -> dict[str, Any]:
    """
    Args:
        check_id (str): The check id of the single finding to render.
        **update (object): Fields of the finding to replace.

    Returns:
        dict[str, Any]: The SARIF ``rules`` entry for that finding.
    """
    document = SarifReporter().to_dict(make_result(_with(check_id=check_id, **update)))
    (rule,) = document["runs"][0]["tool"]["driver"]["rules"]
    return rule


def _result(document: dict[str, Any], index: int = 0) -> dict[str, Any]:
    """
    Args:
        document (dict[str, Any]): A SARIF document.
        index (int): The position of the result to return.

    Returns:
        dict[str, Any]: The ``results`` entry at ``index``.
    """
    return document["runs"][0]["results"][index]


def test_a_declared_cwe_is_tagged_on_the_rule() -> None:
    """Each CWE id a check declared becomes an ODCS ``cwe-<id>`` tag, alongside ``security``."""
    rule = _rule("csrf.form.no-token", cwe=(352, 650))
    assert rule["properties"]["tags"] == ["security", "cwe-352", "cwe-650"]


def test_duplicate_cwe_ids_are_tagged_once() -> None:
    """A repeated id is deduplicated, keeping order (the schema requires ``tags`` to be unique)."""
    rule = _rule("injection.sqli", cwe=(89, 89, 89))
    assert rule["properties"]["tags"] == ["security", "cwe-89"]


def test_the_help_uri_is_the_cwe_mitre_page() -> None:
    """A rule with a declared CWE links to the primary id's MITRE definition page."""
    rule = _rule("injection.sqli", cwe=(89,))
    assert rule["helpUri"] == "https://cwe.mitre.org/data/definitions/89.html"


def test_the_help_uri_falls_back_to_the_reference_without_a_cwe() -> None:
    """With no CWE, ``helpUri`` is the first ``http(s)`` reference, as before P0.1."""
    rule = _rule("http.headers.csp", cwe=(), references=("https://example.org/ref",))
    assert rule["helpUri"] == "https://example.org/ref"


def test_full_description_carries_the_check_description_and_cwe_links() -> None:
    """``fullDescription`` is the check's own description plus a MITRE link per declared CWE."""
    finding = _with(check_id="injection.xss", description="Reflected in q", cwe=(79, 20))
    document = SarifReporter().to_dict(make_result(finding))
    text = _rule_document(document, "injection.xss")["fullDescription"]["text"]
    assert text.startswith("Reflected in q")
    assert "- [CWE-79](https://cwe.mitre.org/data/definitions/79.html)" in text
    assert "- [CWE-20](https://cwe.mitre.org/data/definitions/20.html)" in text


def _rule_document(document: dict[str, Any], check_id: str) -> dict[str, Any]:
    """
    Args:
        document (dict[str, Any]): A SARIF document.
        check_id (str): The rule id to look up.

    Returns:
        dict[str, Any]: That rule.
    """
    return next(r for r in document["runs"][0]["tool"]["driver"]["rules"] if r["id"] == check_id)


def test_full_description_is_present_even_without_a_cwe() -> None:
    """The ``fullDescription`` remains present even when a check has no CWE."""
    finding = _with(check_id="tls.https", description="No HTTPS", cwe=())
    document = SarifReporter().to_dict(make_result(finding))
    rule = _rule_document(document, "tls.https")
    assert rule["fullDescription"] == {"text": "No HTTPS"}
    assert "cwe-" not in "".join(rule["properties"]["tags"])


def test_a_finding_without_a_cwe_still_exports() -> None:
    """An empty ``cwe`` neither raises nor leaves a CWE trace; the document still validates."""
    finding = _with(check_id="http.headers.csp", cwe=(), references=())
    document = SarifReporter().to_dict(make_result(finding))
    rule = _rule_document(document, "http.headers.csp")
    assert rule["properties"]["tags"] == ["security"]
    assert "helpUri" not in rule
    rendered = json.loads(SarifReporter().render(make_result(finding)))
    jsonschema.validate(rendered, _SARIF_SCHEMA)


def test_an_unmapped_cwe_does_not_crash_the_report() -> None:
    """An id WebVigil does not name is still carried: its tag and MITRE link, no invented name."""
    odd = 424242  # a value no check declares; the reporter must not KeyError on it
    rule = _rule("http.headers.csp", cwe=(odd,))
    assert f"cwe-{odd}" in rule["properties"]["tags"]
    assert rule["helpUri"] == f"https://cwe.mitre.org/data/definitions/{odd}.html"
    document = SarifReporter().to_dict(make_result(_with(cwe=(odd,))))
    jsonschema.validate(document, _SARIF_SCHEMA)


def test_sarif_identifies_the_product_as_awss() -> None:
    """The exported SARIF tool identity uses the product name, not its upstream codebase."""
    document = SarifReporter().to_dict(make_result(_with(check_id="injection.sqli")))
    driver = document["runs"][0]["tool"]["driver"]
    assert driver["name"] == "AWSS"
    assert "informationUri" not in driver
    assert document["runs"][0]["results"][0]["partialFingerprints"] == {
        "webvigil/v1": _with(check_id="injection.sqli").fingerprint
    }


def test_the_severity_level_fingerprint_and_locations_are_unchanged() -> None:
    """Adding the CWE fields did not move the fields a baseline diff and a viewer already read."""
    finding = _with(check_id="injection.sqli", cwe=(89,), severity=Severity.HIGH)
    document = SarifReporter().to_dict(make_result(finding))
    rule = _rule_document(document, "injection.sqli")
    result = _result(document)

    # the rule keeps its id / name / severity, and now also carries the CWE
    assert rule["id"] == "injection.sqli"
    assert rule["name"] == "InjectionSqli"
    assert rule["properties"]["security-severity"] == "8.0"
    assert "cwe-89" in rule["properties"]["tags"]

    # the result keeps its ruleId, level, fingerprint, and location
    assert result["ruleId"] == "injection.sqli"
    assert result["level"] == "error"  # HIGH
    assert result["partialFingerprints"] == {"webvigil/v1": finding.fingerprint}
    assert (
        result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
        == "https://example.com/"
    )
    jsonschema.validate(document, _SARIF_SCHEMA)


def test_the_document_still_validates_with_cwe_metadata() -> None:
    """A result mixing declared, missing, and unmapped CWEs validates against the 2.1.0 schema."""
    findings = (
        _with(check_id="injection.sqli", cwe=(89, 209)),
        _with(check_id="http.headers.csp", cwe=()),
        _with(check_id="http.headers.hsts", cwe=(319, 295)),
    )
    document = SarifReporter().to_dict(make_result(*findings))
    jsonschema.validate(document, _SARIF_SCHEMA)


def test_severity_map() -> None:
    """The CWE change leaves the severity-to-level and security-severity maps intact."""
    document = SarifReporter().to_dict(make_result(_with(severity=Severity.CRITICAL, cwe=(918,))))
    rule = _rule_document(document, "http.headers.csp")
    assert _result(document)["level"] == "error"
    assert rule["properties"]["security-severity"] == "9.5"
