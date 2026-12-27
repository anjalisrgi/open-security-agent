import json
import unittest
from open_security_agent.catalog import ROOT
from open_security_agent.sarif import triage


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
