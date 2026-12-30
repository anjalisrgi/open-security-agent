import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from open_security_agent.catalog import ROOT
from open_security_agent.sarif import assessment_to_sarif, triage


class SarifTest(unittest.TestCase):
    def setUp(self):
        self.report=json.loads((ROOT/"examples/results.sarif").read_bytes())
        self.run=self.report["runs"][0]
        self.result=self.run["results"][0]

    def summarize(self):
        return triage(json.dumps(self.report).encode())["candidates"][0]

    def test_external_paths_are_omitted(self):
        for bad in ("https://a.invalid/source","/home/private/file","../outside","file:///secret","file://host/a.py","%2e%2e/test",
                    "C:%5cfoo","C:\\src\\a.py","file:///C:/src/a.py","\\\\host\\share\\a.py","\\src\\a.py","src\\..\\..\\a.py","//[abc","\\\\[abc\\a.py","%5C%5C%5Ba"):
            self.result["locations"][0]["physicalLocation"]["artifactLocation"]={"uri":bad}
            self.assertIsNone(self.summarize()["path"])

    def test_relative_paths_use_forward_slashes(self):
        for uri in ("src/a.py","./src/a.py","src\\a.py",".\\src\\a.py","src%5Ca.py"):
            with self.subTest(uri=uri):
                self.result["locations"][0]["physicalLocation"]["artifactLocation"]={"uri":uri}
                self.assertEqual(self.summarize()["path"],"src/a.py")

    def test_severity_words_become_levels(self):
        for word,level in (("critical","error"),("high","error"),("HIGH","error"),("medium","warning"),("low","note"),
                           ("error","error"),("warning","warning"),("note","note"),("none","none"),
                           ("urgent",None),(7,None),({"nested":"high"},None)):
            with self.subTest(word=word):
                self.result["level"]=word
                self.assertEqual(self.summarize()["reported_level"],level)

    def test_missing_level_uses_the_rule_then_warning(self):
        self.result.pop("level",None)
        self.result.pop("ruleId",None)
        self.result["ruleIndex"]=0
        rule=self.run["tool"]["driver"]["rules"][0]
        for defaults,level in (({"level":"error"},"error"),({},"warning"),(None,"warning"),("error","warning")):
            with self.subTest(defaults=defaults):
                rule["defaultConfiguration"]=defaults
                self.assertEqual(self.summarize()["reported_level"],level)
        rule["defaultConfiguration"]={"level":"note"}
        del self.result["ruleIndex"]
        self.result["ruleId"]=rule["id"]
        self.assertEqual(self.summarize()["reported_level"],"note")
        self.result["ruleId"]="not-in-the-list"
        self.assertEqual(self.summarize()["reported_level"],"warning")
        self.result["kind"]="pass"
        self.assertEqual(self.summarize()["reported_level"],"none")

    def test_missing_level_finds_the_rule_by_index_then_id(self):
        self.run["tool"]["driver"]["rules"]=[{"id":"A","defaultConfiguration":{"level":"note"}},
                                             {"id":"A","defaultConfiguration":{"level":"error"}},
                                             {"id":"B","defaultConfiguration":{"level":"error"}}]
        for fields,level in (({"ruleId":"A","ruleIndex":0},"note"),({"ruleId":"A","ruleIndex":1},"error"),
                             ({"ruleId":"A","rule":{"index":1}},"error"),({"rule":{"id":"B"}},"error"),
                             ({"ruleId":"B/sub"},"error"),({"ruleId":"B/sub/more"},"warning"),({"ruleId":"/sub"},"warning"),
                             ({"ruleId":"B","ruleIndex":-1},"error"),({"ruleId":"B","rule":"text"},"error"),({},"warning"),
                             ({"ruleId":"B","rule":{"toolComponent":{"index":0}}},None)):
            with self.subTest(fields=fields):
                for key in ("level","ruleId","ruleIndex","rule"): self.result.pop(key,None)
                self.result.update(fields)
                self.assertEqual(self.summarize()["reported_level"],level)

    def test_missing_level_is_unresolved_when_the_scan_changed_rule_settings(self):
        self.result.pop("level",None)
        self.result["provenance"]={"invocationIndex":0}
        self.run["invocations"]=[{"executionSuccessful":True}]
        self.assertEqual(self.summarize()["reported_level"],"warning")
        self.run["invocations"][0]["ruleConfigurationOverrides"]=[{"descriptor":{"index":0},"configuration":{"level":"note"}}]
        self.assertIsNone(self.summarize()["reported_level"])
        self.result["level"]="error"
        self.assertEqual(self.summarize()["reported_level"],"error")

    def test_first_location_and_rule_index(self):
        row=self.summarize()
        self.assertEqual((row["path"],row["line"],row["rule"]),("examples/before/sessions.html",2,"SESSION-01"))
        self.assertNotIn("Review form method",str(row))

    def test_indirect_artifact_and_suppression(self):
        self.result["locations"][0]["physicalLocation"]["artifactLocation"]={"index":0}
        self.run["artifacts"]=[{"location":{"uri":"lib/a.py"}}]
        self.result["suppressions"]=[{"kind":"external"}]
        row=self.summarize()
        self.assertEqual(row["path"],"lib/a.py")
        self.assertEqual(row["status"],"needs-review")
        self.assertTrue(row["suppression_recorded"])


class AssessmentSarifTest(unittest.TestCase):
    def _sample_report(self, findings):
        return {
            "schema": "open-security-agent/assessment@1",
            "tool_version": "0.9.0",
            "findings": findings,
        }

    def test_severity_mapping_cwe_tags_and_path_sanitization(self):
        secret = "sk-live-SUPERSECRETVALUE999"
        findings = [
            {"id": "f1", "analyzer": "taint-slice", "category": "sql-injection", "severity": "critical",
             "cwe": "CWE-89", "path": "src\\db.py", "line": 42, "subject": secret, "detail": {"raw": secret}},
            {"id": "f2", "analyzer": "route-audit", "category": "missing-auth-guard", "severity": "high",
             "cwe": 306, "path": "../outside.py", "line": 7},
            {"id": "f3", "analyzer": "crypto-inventory", "category": "weak-key-size", "severity": "medium",
             "cwe": None, "path": "https://example.invalid/a.py", "line": 10},
            {"id": "f4", "analyzer": "dockerfile", "category": "missing-healthcheck", "severity": "low",
             "cwe": "invalid", "path": "./Dockerfile", "line": 1},
            {"id": "f5", "analyzer": "skill-audit", "category": "note-item", "severity": "info",
             "path": "C:\\secrets\\app.py", "line": 3},
            {"id": "f6", "analyzer": "scan:semgrep", "category": "custom-rule", "severity": "mystery",
             "path": "app/main.py", "line": None},
        ]
        sarif = assessment_to_sarif(self._sample_report(findings))
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(sarif["$schema"], "https://json.schemastore.org/sarif-2.1.0.json")
        run = sarif["runs"][0]
        self.assertEqual(run["tool"]["driver"]["name"], "Open Security Agent")
        self.assertEqual(run["tool"]["driver"]["version"], "0.9.0")
        by_id = {r["partialFingerprints"]["openSecurityAgentId/v1"]: r for r in run["results"]}
        self.assertEqual([by_id[k]["level"] for k in ("f1", "f2", "f3", "f4", "f5", "f6")],
                         ["error", "error", "warning", "note", "note", "warning"])
        self.assertEqual(by_id["f1"]["locations"][0]["physicalLocation"],
                         {"artifactLocation": {"uri": "src/db.py"}, "region": {"startLine": 42}})
        self.assertNotIn("locations", by_id["f2"])
        self.assertNotIn("locations", by_id["f3"])
        self.assertNotIn("locations", by_id["f5"])
        self.assertEqual(by_id["f4"]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"], "Dockerfile")
        self.assertNotIn("region", by_id["f6"]["locations"][0]["physicalLocation"])
        self.assertNotIn(secret, json.dumps(sarif))
        rules = {r["id"]: r for r in run["tool"]["driver"]["rules"]}
        self.assertIn("external/cwe/cwe-89", rules["taint-slice/sql-injection"]["properties"]["tags"])
        self.assertIn("external/cwe/cwe-306", rules["route-audit/missing-auth-guard"]["properties"]["tags"])

    def test_output_ordering_is_deterministic(self):
        f_a = {"id": "a", "analyzer": "dockerfile", "category": "rule-a", "severity": "low", "path": "b/Dockerfile", "line": 5}
        f_b = {"id": "b", "analyzer": "taint-slice", "category": "rule-b", "severity": "high", "path": "a.py", "line": 1}
        first = assessment_to_sarif(self._sample_report([f_a, f_b]))
        second = assessment_to_sarif(self._sample_report([f_b, f_a]))
        self.assertEqual(json.dumps(first, sort_keys=True), json.dumps(second, sort_keys=True))
        self.assertEqual(first["runs"][0]["results"][0]["ruleId"], "taint-slice/rule-b")

    def test_cli_assess_writes_sarif_and_rejects_path_inside_scope(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            scope = root / "repo"
            out = root / "out"
            scope.mkdir()
            (scope / "Dockerfile").write_text("FROM python:3.12\nCMD [\"python\"]\n", encoding="utf-8")
            sarif_file = out / "results.sarif"
            proc = subprocess.run(
                [sys.executable, "-m", "open_security_agent", "assess",
                 "--scope", str(scope), "--out", str(out), "--no-pdf", "--sarif", str(sarif_file)],
                cwd=str(ROOT), capture_output=True, text=True, check=False,
            )
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)
            payload = json.loads(proc.stdout)
            self.assertEqual(Path(payload["sarif"]), sarif_file.resolve())
            self.assertTrue((out / "assessment.json").is_file())
            self.assertTrue(sarif_file.is_file())
            doc = json.loads(sarif_file.read_text(encoding="utf-8"))
            self.assertEqual(doc["version"], "2.1.0")
            self.assertEqual(len(doc["runs"]), 1)
            self.assertIsInstance(doc["runs"][0]["results"], list)

            bad = subprocess.run(
                [sys.executable, "-m", "open_security_agent", "assess",
                 "--scope", str(scope), "--out", str(out), "--no-pdf", "--sarif", str(scope / "bad.sarif")],
                cwd=str(ROOT), capture_output=True, text=True, check=False,
            )
            self.assertNotEqual(bad.returncode, 0)
            self.assertIn("--sarif must be outside --scope", bad.stderr)
