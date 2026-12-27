"""Triage local SARIF 2.1.0 reports. Never follow an artifact URI."""
import hashlib
import re
from pathlib import PurePosixPath
from urllib.parse import unquote, urlsplit

from . import finding
from .review import mapping

LEVEL = re.compile(r"(?:none|note|warning|error)\Z")
# Not SARIF levels, but some scanners write their own severity in the level field.
SEVERITIES = {"critical": "error", "high": "error", "medium": "warning", "low": "note"}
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
