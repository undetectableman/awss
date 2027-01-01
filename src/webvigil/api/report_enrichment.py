"""
Web-only report enrichment for finding suppression (spec 028, P0.3).

The engine's reporters render the scan result and nothing else; this module adds the Web
layer's suppression annotation *after* rendering, so the engine and the CLI's reports are
untouched. The annotation is additive and namespaced: JSON and SARIF gain a root
``webvigil`` / ``properties.webvigil`` key holding a ``suppressions`` map keyed by
fingerprint, and HTML and Markdown gain a ``Suppressed findings`` section only when
something is actually suppressed. Per-finding suppression status is also attached to
matching findings (by real fingerprint / resolved per-finding state) without altering
the public Reporter contract.
"""

from __future__ import annotations

import html
import json
import re
from collections.abc import Mapping
from typing import Any

from webvigil.reporting.markdown import _cell as _md_cell

_INTERNAL_PAYLOAD_KEYS = frozenset({"_per_finding_suppressions", "_sarif_finding_meta"})
_HTML_FINDING_SECTION_RE = re.compile(
    r'(<section class="finding">)(.*?)(</section>)',
    re.DOTALL,
)
_MD_FINDING_HEADING_RE = re.compile(r"^## \[[^\]]+\] .+$")
# A CommonMark fence line: up to three spaces, then three or more backticks or tildes.
_MD_FENCE_RE = re.compile(r"^ {0,3}(`{3,}|~{3,})(.*)$")


def _md_finding_heading_ends(body: str) -> list[int]:
    """
    The end offset of every finding heading that is not inside a fenced code block, so
    evidence that looks like a heading is never counted as a finding.
    """
    ends: list[int] = []
    fence = ""  # the opening run of the block we are in, or empty outside one
    offset = 0
    for line in body.split("\n"):
        match = _MD_FENCE_RE.match(line)
        if fence:
            # Closed only by the same character, at least as long, with nothing after it.
            if match and match.group(1).startswith(fence) and not match.group(2).strip():
                fence = ""
        elif match and not (match.group(1)[0] == "`" and "`" in match.group(2)):
            fence = match.group(1)
        elif _MD_FINDING_HEADING_RE.match(line):
            ends.append(offset + len(line))
        offset += len(line) + 1
    return ends


def enrich(format: str, body: str, payload: Mapping[str, Any]) -> str:
    """
    Add the ``suppressions`` annotation to a rendered report, per its format.

    Args:
        format (str): One of ``"json"``, ``"sarif"``, ``"html"``, ``"md"`` — the same names
            :data:`webvigil.api.routes.reports._FORMATS` validates against.
        body (str): The engine reporter's rendered document (already ``safe_text``-ed).
        payload (Mapping[str, Any]): The annotation, shaped ``{"suppressions": {<fingerprint>:
            {"status", "reason", "username", "created_at", "event_id"}}}``. An empty
            ``suppressions`` map is still emitted for the machine formats (stable presence);
            the document formats omit the section entirely.

    Returns:
        str: The annotated document.

    Raises:
        ValueError: When ``format`` is not one of the four report formats.
    """
    if format == "json":
        return _json_enrich(body, payload)
    if format == "sarif":
        return _sarif_enrich(body, payload)
    if format == "html":
        return _html_enrich(body, payload)
    if format == "md":
        return _md_enrich(body, payload)
    raise ValueError(f"unknown report format: {format!r}")


def _public_payload(payload: Mapping[str, Any]) -> dict[str, Any]:
    """Return a copy of ``payload`` without internal enrichment-only keys."""
    return {k: v for k, v in payload.items() if k not in _INTERNAL_PAYLOAD_KEYS}


def _rows(payload: Mapping[str, Any]) -> Mapping[str, Mapping[str, Any]]:
    """The ``suppressions`` map of the payload, empty when absent."""
    rows = payload.get("suppressions")
    return rows if isinstance(rows, Mapping) else {}


def _per_finding_list(payload: Mapping[str, Any]) -> list[Mapping[str, Any] | None] | None:
    """Optional ordered per-finding suppression list aligned with sorted findings."""
    raw = payload.get("_per_finding_suppressions")
    if isinstance(raw, list):
        return raw
    return None


def _json_enrich(body: str, payload: Mapping[str, Any]) -> str:
    """
    Insert ``"webvigil"`` as a root key of the JSON document and attach per-finding
    ``suppression`` metadata when a finding is suppressed.

    When nothing is suppressed and no per-finding suppression is present, keeps the
    byte-surgical root-key insert so unannotated JSON matches the engine document.
    """
    rows = _rows(payload)
    per_finding = _per_finding_list(payload)
    public_payload = _public_payload(payload)

    if not rows and not per_finding:
        fragment = json.dumps(public_payload, indent=2)
        indented = "\n".join("  " + line for line in fragment.split("\n"))
        assert body.endswith("}"), "the JSON reporter's document ends in a closing brace"
        return body[:-1] + ',\n  "webvigil": ' + indented + "\n}"

    document = json.loads(body)
    findings = document.get("findings")
    if isinstance(findings, list):
        if per_finding is not None and len(per_finding) == len(findings):
            for finding_obj, info in zip(findings, per_finding, strict=True):
                if isinstance(finding_obj, dict) and info:
                    finding_obj["suppression"] = dict(info)
        else:
            for finding_obj in findings:
                if not isinstance(finding_obj, dict):
                    continue
                fp = finding_obj.get("fingerprint")
                if isinstance(fp, str) and fp in rows:
                    finding_obj["suppression"] = dict(rows[fp])
    document["webvigil"] = public_payload
    return json.dumps(document, indent=2)


def _sarif_enrich(body: str, payload: Mapping[str, Any]) -> str:
    """
    Put the annotation under ``tool.driver.properties.webvigil`` of the SARIF document,
    and attach standard ``suppressions`` plus AWSS metadata to matching ``results[*]``.
    """
    document = json.loads(body)
    run = document["runs"][0]
    driver = run["tool"]["driver"]
    driver.setdefault("properties", {})["webvigil"] = _public_payload(payload)

    results = run.get("results")
    per_finding = _per_finding_list(payload)
    raw_finding_meta = payload.get("_sarif_finding_meta")
    finding_meta = raw_finding_meta if isinstance(raw_finding_meta, list) else None
    rows = _rows(payload)
    if isinstance(results, list) and results:
        meta_aligned = finding_meta is not None and len(finding_meta) == len(results)
        for idx, result_obj in enumerate(results):
            if not isinstance(result_obj, dict):
                continue
            props = result_obj.setdefault("properties", {})
            if isinstance(props, dict) and meta_aligned and finding_meta is not None:
                meta_entry = finding_meta[idx]
                if isinstance(meta_entry, Mapping):
                    confidence_info = meta_entry.get("confidence")
                    evidence_info = meta_entry.get("evidence")
                    awss_meta: dict[str, Any] = {}
                    if isinstance(confidence_info, Mapping):
                        awss_meta["confidence"] = {
                            "name": confidence_info.get("name"),
                            "value": confidence_info.get("value"),
                        }
                    if isinstance(evidence_info, Mapping):
                        labels = evidence_info.get("labels")
                        awss_meta["evidence"] = {
                            "count": evidence_info.get("count", 0),
                            "labels": list(labels) if isinstance(labels, list) else [],
                        }
                    if awss_meta:
                        props["webvigil_finding"] = awss_meta

            info: Mapping[str, Any] | None = None
            if per_finding is not None and idx < len(per_finding):
                info = per_finding[idx]
            else:
                fps = result_obj.get("partialFingerprints")
                fp = fps.get("webvigil/v1") if isinstance(fps, Mapping) else None
                if isinstance(fp, str) and fp in rows:
                    info = rows[fp]
            if not info:
                continue
            suppression_entry: dict[str, Any] = {
                "kind": "external",
            }
            if info.get("reason"):
                suppression_entry["justification"] = str(info["reason"])
            result_obj["suppressions"] = [suppression_entry]
            if isinstance(props, dict):
                props["webvigil"] = {
                    "status": info.get("status", "suppressed"),
                    "reason": info.get("reason"),
                    "username": info.get("username"),
                    "created_at": info.get("created_at"),
                    "event_id": info.get("event_id"),
                    "scope": info.get("scope", "single"),
                }

    return json.dumps(document, indent=2)


def _html_row(fingerprint: str, info: Mapping[str, Any]) -> str:
    """One table row for a suppressed finding, with every value escaped for HTML."""
    reason = html.escape(info["reason"]) if info.get("reason") else ""
    username = html.escape(str(info.get("username", "")))
    created_at = html.escape(str(info.get("created_at", "")))
    scope_val = info.get("scope")
    scope_cell = (
        f"<td>{html.escape(str(scope_val))}</td>"
        if scope_val in ("global", "single")
        else "<td></td>"
    )
    return (
        f"        <tr><td>{html.escape(fingerprint)}</td>"
        f"<td>{reason}</td><td>{username}</td><td>{created_at}</td>{scope_cell}</tr>\n"
    )


def _html_finding_suppression_block(info: Mapping[str, Any]) -> str:
    """Inline HTML badge + metadata for a single suppressed finding."""
    parts = [
        '<span class="badge suppressed" ' 'style="background:#4b5563;color:#fff;">SUPPRESSED</span>'
    ]
    details: list[str] = []
    if info.get("reason"):
        details.append(f"reason: {html.escape(str(info['reason']))}")
    if info.get("username"):
        details.append(f"by {html.escape(str(info['username']))}")
    scope_val = info.get("scope")
    if scope_val in ("global", "single"):
        details.append(f"scope: {html.escape(str(scope_val))}")
    meta = f" ({'; '.join(details)})" if details else ""
    return f'    <p class="kv suppression-meta">{parts[0]}{meta}</p>\n'


def _html_profile_section(profile: Mapping[str, Any]) -> str:
    """A ``Scan profile`` section for the document formats, every value HTML-escaped."""
    lines = [
        '  <section class="profile">\n'
        "    <h2>Scan profile</h2>\n"
        "    <table>\n"
        "      <tbody>\n"
        f"        <tr><td>Profile</td><td>{html.escape(str(profile.get('id', '')))}</td></tr>\n"
    ]
    if profile.get("auth_required_on_active"):
        lines.append("        <tr><td>Authorization</td><td>required for active checks</td></tr>\n")
    opt_ins = profile.get("opt_in_checks") or []
    if opt_ins:
        lines.append(
            "        <tr><td>Opt-in checks</td><td>"
            + " ".join(f"<code>{html.escape(c)}</code>" for c in opt_ins)
            + "</td></tr>\n"
        )
    kinds = profile.get("enabled_kinds") or []
    if kinds:
        lines.append(
            "        <tr><td>Enabled injection kinds</td><td>"
            + " ".join(f"<code>{html.escape(k)}</code>" for k in kinds)
            + "</td></tr>\n"
        )
    limits = profile.get("limits") or {}
    for check, cap in limits.items():
        lines.append(
            "        <tr><td>"
            f"{html.escape(check)}</td><td>up to {html.escape(str(cap))}</td></tr>\n"
        )
    lines.append("      </tbody>\n    </table>\n  </section>\n")
    return "".join(lines)


def _html_enrich(body: str, payload: Mapping[str, Any]) -> str:
    """
    Annotate suppressed findings in place (when ordered per-finding metadata is provided)
    and append ``Scan profile`` / ``Suppressed findings`` sections before ``</body>``.
    """
    rows = _rows(payload)
    profile = payload.get("profile")
    per_finding = _per_finding_list(payload)

    updated_body = body
    if per_finding:
        sections = list(_HTML_FINDING_SECTION_RE.finditer(updated_body))
        if len(sections) == len(per_finding):
            pieces: list[str] = []
            last_end = 0
            for match, info in zip(sections, per_finding, strict=True):
                pieces.append(updated_body[last_end : match.start()])
                opening, inner, closing = match.group(1), match.group(2), match.group(3)
                if info:
                    block = _html_finding_suppression_block(info)
                    inner = "\n" + block + inner.lstrip("\n")
                pieces.append(opening + inner + closing)
                last_end = match.end()
            pieces.append(updated_body[last_end:])
            updated_body = "".join(pieces)

    if not rows and not profile:
        return updated_body
    sections_html = ""
    if profile:
        sections_html += _html_profile_section(profile)
    if rows:
        table = "".join(_html_row(fingerprint, info) for fingerprint, info in rows.items())
        sections_html += (
            '  <section class="suppressions">\n'
            "    <h2>Suppressed findings</h2>\n"
            "    <table>\n"
            "      <thead>\n"
            "        <tr><th>Fingerprint</th><th>Reason</th><th>Recorded by</th>"
            "<th>At</th><th>Scope</th></tr>\n"
            "      </thead>\n"
            "      <tbody>\n"
            f"{table}"
            "      </tbody>\n"
            "    </table>\n"
            "  </section>\n"
        )
    return updated_body.replace("</body>", sections_html + "</body>")


def _md_profile_lines(profile: Mapping[str, Any]) -> list[str]:
    """The ``Scan profile`` block for the Markdown document, values cell-escaped."""
    lines = ["## Scan profile", ""]
    lines.append(f"- Profile: `{_md_cell(str(profile.get('id', '')))}`")
    if profile.get("auth_required_on_active"):
        lines.append("- Authorization: required for active checks")
    opt_ins = profile.get("opt_in_checks") or []
    if opt_ins:
        lines.append("- Opt-in checks: " + " ".join(f"`{_md_cell(c)}`" for c in opt_ins))
    kinds = profile.get("enabled_kinds") or []
    if kinds:
        lines.append("- Enabled injection kinds: " + " ".join(f"`{_md_cell(k)}`" for k in kinds))
    for check, cap in (profile.get("limits") or {}).items():
        lines.append(f"- Limit {_md_cell(check)}: {cap}")
    return lines


def _md_finding_suppression_line(info: Mapping[str, Any]) -> str:
    """Markdown bullet line indicating SUPPRESSED status, reason, username, and scope."""
    parts = ["SUPPRESSED"]
    if info.get("reason"):
        parts.append(f"reason: {_md_cell(str(info['reason']))}")
    if info.get("username"):
        parts.append(f"by {_md_cell(str(info['username']))}")
    scope_val = info.get("scope")
    if scope_val in ("global", "single"):
        parts.append(f"scope: {_md_cell(str(scope_val))}")
    return "- Suppression: " + " · ".join(parts)


def _md_enrich(body: str, payload: Mapping[str, Any]) -> str:
    """
    Annotate suppressed findings in place (when ordered per-finding metadata is provided)
    and append ``## Scan profile`` / ``## Suppressed findings`` blocks.
    """
    rows = _rows(payload)
    profile = payload.get("profile")
    per_finding = _per_finding_list(payload)

    updated_body = body
    if per_finding:
        heading_ends = _md_finding_heading_ends(updated_body)
        if len(heading_ends) == len(per_finding):
            pieces: list[str] = []
            last_end = 0
            for end, info in zip(heading_ends, per_finding, strict=True):
                pieces.append(updated_body[last_end:end])
                if info:
                    pieces.append("\n" + _md_finding_suppression_line(info))
                last_end = end
            pieces.append(updated_body[last_end:])
            updated_body = "".join(pieces)

    if not rows and not profile:
        return updated_body
    blocks = []
    if profile:
        blocks.append("\n".join(_md_profile_lines(profile)))
    if rows:
        lines = [
            "## Suppressed findings",
            "",
            "| Fingerprint | Reason | Recorded by | At | Scope |",
            "| --- | --- | --- | --- | --- |",
        ]
        for fingerprint, info in rows.items():
            reason = _md_cell(info["reason"]) if info.get("reason") else ""
            username = _md_cell(str(info.get("username", "")))
            created_at = str(info.get("created_at", ""))
            scope_val = info.get("scope")
            scope_cell = _md_cell(str(scope_val)) if scope_val in ("global", "single") else ""
            lines.append(f"| {fingerprint} | {reason} | {username} | {created_at} | {scope_cell} |")
        blocks.append("\n".join(lines))
    return updated_body + "\n" + "\n\n".join(blocks) + "\n"
