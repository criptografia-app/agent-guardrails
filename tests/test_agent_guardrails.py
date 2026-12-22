import contextlib
import io
import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import agent_guardrails  # noqa: E402

FIXTURES = Path(__file__).resolve().parent.parent / "fixtures"


class TestAgentGuardrails(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = agent_guardrails.scan(FIXTURES)
        cls.rules = {f["rule"] for f in cls.report["findings"]}

    def test_detects_excess_permissions(self):
        self.assertIn("wildcard-permission", self.rules)

    def test_detects_dangerous_tools_and_bypasses(self):
        self.assertIn("dangerous-tool-shell", self.rules)
        self.assertIn("dangerous-tool-file-write", self.rules)
        self.assertIn("approval-bypass", self.rules)
        self.assertIn("unrestricted-network", self.rules)
        self.assertIn("privilege-escalation", self.rules)

    def test_detects_secret_and_egress(self):
        self.assertIn("secret-in-config", self.rules)
        self.assertIn("egress-url", self.rules)
        self.assertIn("plaintext-http-egress", self.rules)

    def test_secret_evidence_is_redacted(self):
        blob = json.dumps(self.report)
        self.assertNotIn("FAKE-EXAMPLE-TOKEN-1234567890", blob)
        self.assertIn("<redacted>", blob)

    def test_clean_config_has_no_findings(self):
        clean = [f for f in self.report["findings"] if f["file"].endswith("clean.json")]
        self.assertEqual(clean, [])

    @staticmethod
    def _quiet(fn, *args):
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            return fn(args[0])

    def test_markdown_and_fail_on(self):
        self.assertIn("# agent-guardrails report", agent_guardrails.to_markdown(self.report))
        self.assertEqual(self._quiet(agent_guardrails.main, [str(FIXTURES), "--fail-on", "critical"]), 1)
        self.assertEqual(self._quiet(agent_guardrails.main, [str(FIXTURES / "clean.json"), "--fail-on", "low"]), 0)
        self.assertEqual(self._quiet(agent_guardrails.main, ["/nonexistent-agent-guardrails-path"]), 2)



class TestUrlRedaction(unittest.TestCase):
    def test_url_credentials_and_query_never_printed(self):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            cfg = Path(d) / "agent.yaml"
            cfg.write_text('endpoint: "https://api.x.io/hook?token=LEAKME123"\n'
                           'mirror: http://user:hunter2pass@mirror.internal/v1#frag-SECRET\n',
                           encoding="utf-8")
            report = agent_guardrails.scan(cfg)
        blob = json.dumps(report) + agent_guardrails.to_markdown(report)
        for secret in ("LEAKME123", "hunter2pass", "frag-SECRET"):
            self.assertNotIn(secret, blob)
        self.assertIn("https://api.x.io/hook", blob)
        self.assertIn("http://mirror.internal/v1", blob)

if __name__ == "__main__":
    unittest.main()
