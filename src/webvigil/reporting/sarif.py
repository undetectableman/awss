"""
SARIF 2.1.0 reporter (RF-22, ADR-7).

The document is built by hand — a small, fixed slice of SARIF. A schema test
guards the mapping.

A finding's title, description and location carry what the scanned site sent, and a SARIF viewer
renders ``[text](target)`` inside a message as a link. So the brackets in a message are escaped,
a rule is described by its fixed check id (not by the title of whichever finding came first),
``helpUri`` is only an ``http(s)`` URL, and a location is percent-encoded into a valid URI.

A rule also carries the CWE identifiers its check declared: every id is echoed into
``properties.tags`` (a stable taxonomy reference even for an id AWSS does not name), and a MITRE
definition link for each id appears in the rule's ``fullDescription``; the primary id's MITRE page
is the ``helpUri`` (the first ``http(s)`` reference is the fallback when no CWE is declared). AWSS
never names a CWE it does not know — it only carries the id the check itself stamped onto the
finding, and an id it has not seen is never dropped.
"""

from __future__ import annotations

import json
import re
from typing import Any
from urllib.parse import quote

from webvigil.core.findings import Finding, Severity
from webvigil.core.output import Sink, safe_text
from webvigil.core.result import ScanResult
from webvigil.core.urls import is_http_url
from webvigil.reporting._ordering import sort_findings

_SCHEMA_URI = (
    "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json"
)
# SARIF 2.1.0 section 3.11.6: a literal bracket in a plain-text message is escaped with a
# backslash, and so is a literal backslash, so ``[text](1)`` from the site stays text.
_MESSAGE_ESCAPE_RE = re.compile(r"[\\[\]]")
# A percent is a valid URI escape only when followed by exactly two hexadecimal digits.
_INVALID_PERCENT_RE = re.compile(r"%(?![0-9A-Fa-f]{2})")
# What a URI may hold as it is (RFC 3986 reserved and unreserved characters, and ``%`` so an
# existing escape is kept); anything else, a space or a non-ASCII character, is percent-encoded.
_URI_SAFE = ":/?#[]@!$&'()*+,;=%~"

_LEVEL_BY_SEVERITY = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
    Severity.INFO: "note",
}
_SECURITY_SEVERITY = {
    Severity.CRITICAL: "9.5",
    Severity.HIGH: "8.0",
    Severity.MEDIUM: "5.0",
    Severity.LOW: "3.0",
    Severity.INFO: "1.0",
}
# Where MITRE documents a CWE definition. ``helpUri`` and the links in a rule's
# ``fullDescription`` point at this page for each CWE id the check declared. The link is built
# mechanically from the id, so it is always valid — and AWSS never names a CWE it does not
# know, it only carries the id the check itself stamped onto the finding.
_CWE_DEFINITION_URI = "https://cwe.mitre.org/data/definitions/{number}.html"


class SarifReporter:
    """Maps a scan result onto a single-run SARIF 2.1.0 document for CI code scanning."""

    fmt = "sarif"

    def render(self, result: ScanResult) -> str:
        """
        Args:
            result (ScanResult): The scan result.

        Returns:
            str: The SARIF document as indented JSON.
        """
        # ``json.dumps`` escapes every non-ASCII character, so the profile finds nothing to
        # change: it is called so that the two JSON writers share one rule.
        return safe_text(json.dumps(self.to_dict(result), indent=2), Sink.JSON)

    def to_dict(self, result: ScanResult) -> dict[str, Any]:
        """
        Build the SARIF document as a plain dict.

        Args:
            result (ScanResult): The scan result.

        Returns:
            dict[str, Any]: One ``run`` with a ``rules`` entry per distinct
                check id and a ``results`` entry per finding.
        """
        findings = tuple(sort_findings(result.findings))
        rules = [_rule(finding) for finding in _unique_rules(findings)]
        run: dict[str, Any] = {
            "tool": {
                "driver": {
                    "name": "AWSS",
                    "version": result.metadata.tool_version,
                    "rules": rules,
                }
            },
            "results": [_result(finding) for finding in findings],
        }
        if result.warnings or result.incomplete:
            run["invocations"] = [
                {
                    "executionSuccessful": not result.incomplete,
                    "toolExecutionNotifications": [
                        {"level": "warning", "message": {"text": warning}}
                        for warning in result.warnings
                    ],
                }
            ]
        return {
            "$schema": _SCHEMA_URI,
            "version": "2.1.0",
            "runs": [run],
        }


def _unique_rules(findings: tuple[Finding, ...]) -> list[Finding]:
    """
    Args:
        findings (tuple[Finding, ...]): All findings.

    Returns:
        list[Finding]: One representative finding per distinct ``check_id``,
            first occurrence kept.
    """
    seen: dict[str, Finding] = {}
    for finding in findings:
        seen.setdefault(finding.check_id, finding)
    return list(seen.values())


def _rule(finding: Finding) -> dict[str, Any]:
    """
    Args:
        finding (Finding): A representative finding for one check.

    Returns:
        dict[str, Any]: The SARIF ``rules`` entry — id, PascalCase name, a short
            description built from the id, the check's description as a
            ``fullDescription`` (with a MITRE link for each CWE id the check
            declared), the CWE ids in ``properties.tags``, ``security-severity``,
            and a ``helpUri`` that points at the primary CWE's MITRE definition
            when one is declared, else at the first ``http(s)`` reference.
    """
    rule: dict[str, Any] = {
        "id": finding.check_id,
        "name": _pascal_case(finding.check_id),
        "shortDescription": {"text": f"AWSS check {finding.check_id}"},
        "fullDescription": {"text": _full_description(finding)},
        "properties": {
            "tags": _tags(finding),
            "security-severity": _SECURITY_SEVERITY[finding.severity],
        },
    }
    help_uri = _help_uri(finding)
    if help_uri is not None:
        rule["helpUri"] = help_uri
    return rule


def _unique_cwes(finding: Finding) -> list[int]:
    """
    Args:
        finding (Finding): A finding.

    Returns:
        list[int]: The CWE ids the check declared, deduplicated, order kept.
    """
    return list(dict.fromkeys(finding.cwe))


def _cwe_uri(number: int) -> str:
    """
    Args:
        number (int): A CWE id.

    Returns:
        str: The MITRE page documenting that CWE.
    """
    return _CWE_DEFINITION_URI.format(number=number)


def _tags(finding: Finding) -> list[str]:
    """
    Args:
        finding (Finding): A finding.

    Returns:
        list[str]: The rule's ``tags`` — the constant ``security`` tag plus a
            ``cwe-<id>`` tag for every CWE id the check declared (the ODCS
            spelling SARIF code-scanning tools recognise as a taxonomy reference).
    """
    return ["security", *[f"cwe-{number}" for number in _unique_cwes(finding)]]


def _full_description(finding: Finding) -> str:
    """
    Args:
        finding (Finding): A finding.

    Returns:
        str: The check's own description, followed by a MITRE link for each CWE id
            it declared. Markdown, and authored by AWSS, not the scanned site.
    """
    text = finding.description
    cwes = _unique_cwes(finding)
    if cwes:
        text += "\n\n" + "\n".join(f"- [CWE-{number}]({_cwe_uri(number)})" for number in cwes)
    return text


def _help_uri(finding: Finding) -> str | None:
    """
    Args:
        finding (Finding): A finding.

    Returns:
        str | None: The MITRE page for the check's primary CWE when it declared one,
            else the first ``http(s)`` reference, else ``None``.
    """
    cwes = _unique_cwes(finding)
    if cwes:
        return _cwe_uri(cwes[0])
    return next(
        (
            ref
            for ref in finding.references
            if is_http_url(ref) and not _INVALID_PERCENT_RE.search(ref)
        ),
        None,
    )


def _result(finding: Finding) -> dict[str, Any]:
    """
    Args:
        finding (Finding): A finding.

    Returns:
        dict[str, Any]: The SARIF ``results`` entry — rule id, level, message,
            a physical location (and a logical location for the parameter /
            header / cookie), and the stable fingerprint.
    """
    safe_url = _INVALID_PERCENT_RE.sub("%25", finding.location.url)
    uri = quote(safe_url, safe=_URI_SAFE)
    location: dict[str, Any] = {
        "physicalLocation": {"artifactLocation": {"uri": uri}},
    }
    if finding.location.key:
        # The parameter / header / cookie the finding is about (spec 006 ADR-8).
        location["logicalLocations"] = [
            {
                "name": finding.location.key,
                "kind": "parameter" if finding.location.param else "member",
                "fullyQualifiedName": f"{finding.location.method} {uri}#{finding.location.key}",
            }
        ]
    return {
        "ruleId": finding.check_id,
        "level": _LEVEL_BY_SEVERITY[finding.severity],
        "message": {"text": _message(f"{finding.title}. {finding.description}")},
        "locations": [location],
        "partialFingerprints": {"webvigil/v1": finding.fingerprint},
        "properties": {
            "webvigil_finding": {
                "confidence": {
                    "name": finding.confidence.name,
                    "value": int(finding.confidence),
                },
                "evidence": {
                    "count": len(finding.evidence),
                    "labels": [item.label for item in finding.evidence],
                },
            }
        },
    }


def _message(text: str) -> str:
    """
    Args:
        text (str): Plain text for a SARIF ``message``.

    Returns:
        str: ``text`` with every backslash and square bracket escaped, so a viewer shows it as
            written instead of rendering an embedded link.
    """
    return _MESSAGE_ESCAPE_RE.sub(lambda m: "\\" + m.group(), text)


def _pascal_case(check_id: str) -> str:
    """
    Args:
        check_id (str): A dotted, hyphenated check id.

    Returns:
        str: The id as a single PascalCase token, for the SARIF rule ``name``.
    """
    return "".join(
        part.capitalize() for part in check_id.replace(".", " ").replace("-", " ").split()
    )
