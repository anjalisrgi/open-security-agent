"""Triage local SARIF 2.1.0 reports and export assessments as SARIF 2.1.0."""
import hashlib
import re
from pathlib import PurePosixPath
from urllib.parse import quote, unquote, urlsplit

from . import finding
from .review import mapping

LEVEL = re.compile(r"(?:none|note|warning|error)\Z")
# Not SARIF levels, but some scanners write their own severity in the level field.
SEVERITIES = {"critical": "error", "high": "error", "medium": "warning", "low": "note"}
ASSESS_SARIF_LEVELS = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
    "low": "note",
    "info": "note",
    "unrated": "warning",
}
ASSESS_SEVERITY_ORDER = ("critical", "high", "medium", "low", "unrated", "info")
CWE_RE = re.compile(r"CWE-(\d+)\Z", re.IGNORECASE)
TOOL_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9 _.:/+()-]{0,99}\Z")


def label(value, pattern):
    """Echo a scanner-supplied label only when it is a short identifier, never free text."""
    return value if isinstance(value, str) and pattern.fullmatch(value) else None


def array(obj, key):
    value = mapping(obj).get(key, [])
    if not isinstance(value, list):
        raise ValueError(f"Expected an array for {key}")
    return value


def location(result, run):
    spots = array(result, "locations")
    if not spots:
        return None, None
    physical = mapping(mapping(spots[0]).get("physicalLocation", {}))
    artifact = mapping(physical.get("artifactLocation", {}))
    index = artifact.get("index")
    if "uri" not in artifact and type(index) is int:
        artifacts = array(run, "artifacts")
        if 0 <= index < len(artifacts):
            artifact = mapping(mapping(artifacts[index]).get("location", {}))
    raw = artifact.get("uri")
    if not isinstance(raw, str):
        return None, None
    # Windows scanners write "src\app.py". A drive or network path is still refused below.
    try:
        uri = urlsplit(unquote(raw).replace("\\", "/"))
    except ValueError:  # for example "//[host"
        return None, None
    path = PurePosixPath(uri.path)
    if (uri.scheme or uri.netloc or uri.query or uri.fragment or path.is_absolute()
            or ".." in path.parts or not path.parts):
        return None, None
    line = mapping(physical.get("region", {})).get("startLine")
    relative = finding.relative_location(path.as_posix())
    if relative is None:
        return None, None
    return relative, finding.line_number(line)


def described_rule(result, reference, rules):
    """Find the driver rule by index, which is unique, or else by id (section 3.52)."""
    for index in (result.get("ruleIndex"), reference.get("index")):
        if type(index) is int and 0 <= index < len(rules):
            return mapping(rules[index])
    for rule_id in (result.get("ruleId"), reference.get("id")):
        if isinstance(rule_id, str):
            # A result can add one part to the id of its rule: "abc/def" for "abc".
            for candidate in (rule_id, rule_id.rpartition("/")[0]):
                for rule in rules:
                    if candidate and isinstance(rule, dict) and rule.get("id") == candidate:
                        return rule
    return {}


def overridden(result, run):
    """Tell whether the scanner was started with its own rule settings, which are not read here."""
    index = mapping(result.get("provenance") or {}).get("invocationIndex")
    invocations = array(run, "invocations")
    return (type(index) is int and 0 <= index < len(invocations)
            and bool(mapping(invocations[index]).get("ruleConfigurationOverrides")))


def level(result, run, rules):
    """Return the SARIF level, with the defaults of section 3.27.10 when the result has none."""
    value = result.get("level")
    if value is None:
        if result.get("kind", "fail") != "fail":
            return "none"
        reference = result.get("rule")
        reference = reference if isinstance(reference, dict) else {}
        if "toolComponent" in reference or overridden(result, run):
            return None
        defaults = described_rule(result, reference, rules).get("defaultConfiguration")
        value = (defaults.get("level") if isinstance(defaults, dict) else None) or "warning"
    if isinstance(value, str):
        value = SEVERITIES.get(value.lower(), value)
    return label(value, LEVEL)


def triage(raw):
    report = mapping(finding.parse(raw))
    if report.get("version") != "2.1.0" or "runs" not in report:
        raise ValueError("Expected SARIF 2.1.0 with a runs array")
    findings = []
    for run_index, run in enumerate(array(report, "runs")):
        driver = mapping(mapping(mapping(run).get("tool")).get("driver"))
        rules = array(driver, "rules")
        for result_index, result in enumerate(array(run, "results")):
            result = mapping(result)
            rule = result.get("ruleId")
            i = result.get("ruleIndex")
            if rule is None and type(i) is int and 0 <= i < len(rules):
                rule = mapping(rules[i]).get("id")
            path, line = location(result, run)
            findings.append({"at": f"/runs/{run_index}/results/{result_index}",
                             "tool": label(driver.get("name"), TOOL_NAME),
                             "rule": label(rule, finding.TOKEN), "path": path, "line": line,
                             "reported_level": level(result, run, rules),
                             "suppression_recorded": bool(array(result,"suppressions")),
                             "status": "needs-review"})
    return {"format":"open_security_agent.sarif-triage/1", "input_sha256":hashlib.sha256(raw).hexdigest(),
            "candidates":findings}


def _safe_relative_uri(raw_path):
    """Normalize a repository-relative path for SARIF artifactLocation.uri or return None."""
    if not isinstance(raw_path, str) or not raw_path.strip():
        return None
    try:
        parsed = urlsplit(unquote(raw_path).replace("\\", "/"))
    except ValueError:
        return None
    path = PurePosixPath(parsed.path)
    if (parsed.scheme or parsed.netloc or parsed.query or parsed.fragment or path.is_absolute()
            or ".." in path.parts or not path.parts):
        return None
    rel = finding.relative_location(path.as_posix())
    return quote(rel, safe="/") if rel is not None else None


def _normalize_cwe(raw_cwe):
    """Return canonical ('CWE-N', 'external/cwe/cwe-N') pair or (None, None)."""
    if isinstance(raw_cwe, int) and not isinstance(raw_cwe, bool) and raw_cwe > 0:
        return f"CWE-{raw_cwe}", f"external/cwe/cwe-{raw_cwe}"
    if isinstance(raw_cwe, str):
        match = CWE_RE.fullmatch(raw_cwe.strip())
        if match:
            num = int(match.group(1))
            if num > 0:
                return f"CWE-{num}", f"external/cwe/cwe-{num}"
    return None, None


def assessment_to_sarif(report):
    """Convert an open-security-agent assessment@1 dict into a deterministic SARIF 2.1.0 dict.

    Messages use only rule/category metadata and severity so secrets or untrusted
    source snippets are never echoed into uploaded CI artifacts.
    """
    data = mapping(report)
    raw_findings = array(data, "findings")
    sev_rank = {name: idx for idx, name in enumerate(ASSESS_SEVERITY_ORDER)}

    normalized = []
    for item in raw_findings:
        row = mapping(item)
        analyzer = label(row.get("analyzer"), finding.TOKEN) or "analyzer"
        category = label(row.get("category"), finding.TOKEN) or "finding"
        rule_id = f"{analyzer}/{category}"
        raw_sev = row.get("severity")
        severity = raw_sev if isinstance(raw_sev, str) and raw_sev in ASSESS_SARIF_LEVELS else "unrated"
        uri = _safe_relative_uri(row.get("path"))
        line = finding.line_number(row.get("line"))
        cwe_label, cwe_tag = _normalize_cwe(row.get("cwe"))
        fid = label(row.get("id"), finding.TOKEN)
        normalized.append({
            "rank": sev_rank.get(severity, len(ASSESS_SEVERITY_ORDER)),
            "rule_id": rule_id,
            "analyzer": analyzer,
            "category": category,
            "severity": severity,
            "level": ASSESS_SARIF_LEVELS[severity],
            "uri": uri,
            "line": line,
            "cwe": cwe_label,
            "cwe_tag": cwe_tag,
            "id": fid or "",
        })

    normalized.sort(key=lambda r: (r["rank"], r["rule_id"], r["uri"] or "", r["line"] or 0, r["id"]))

    rules_by_id = {}
    results = []
    for row in normalized:
        rule_id = row["rule_id"]
        if rule_id not in rules_by_id:
            tags = ["security"]
            if row["cwe_tag"]:
                tags.append(row["cwe_tag"])
            rules_by_id[rule_id] = {
                "id": rule_id,
                "name": row["category"],
                "shortDescription": {"text": f"{row['category']} ({row['analyzer']})"},
                "defaultConfiguration": {"level": row["level"]},
                "properties": {"tags": tags},
            }
        elif row["cwe_tag"] and row["cwe_tag"] not in rules_by_id[rule_id]["properties"]["tags"]:
            rules_by_id[rule_id]["properties"]["tags"].append(row["cwe_tag"])

        cwe_suffix = f" [{row['cwe']}]" if row["cwe"] else ""
        msg = (
            f"Security review candidate ({row['severity']}): "
            f"{row['category']} reported by {row['analyzer']}.{cwe_suffix}"
        )
        result = {
            "ruleId": rule_id,
            "level": row["level"],
            "message": {"text": msg},
            "properties": {
                "analyzer": row["analyzer"],
                "category": row["category"],
                "severity": row["severity"],
            },
        }
        if row["cwe"]:
            result["properties"]["cwe"] = row["cwe"]
        if row["id"]:
            result["partialFingerprints"] = {"openSecurityAgentId/v1": row["id"]}
        if row["uri"]:
            physical = {"artifactLocation": {"uri": row["uri"]}}
            if row["line"] is not None:
                physical["region"] = {"startLine": row["line"]}
            result["locations"] = [{"physicalLocation": physical}]
        results.append(result)

    driver = {
        "name": "Open Security Agent",
        "rules": [rules_by_id[k] for k in sorted(rules_by_id)],
    }
    version = data.get("tool_version")
    if isinstance(version, str) and version.strip():
        driver["version"] = version.strip()

    return {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [{"tool": {"driver": driver}, "results": results}],
    }
