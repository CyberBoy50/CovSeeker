"""Rule tests: positive + negative cases for CS-001 … CS-013."""

import unittest

from covseeker.rules import RULES, scan_source


def findings_for(code, *, is_test=False, enabled=None):
    findings, error = scan_source(code, "sample.py", is_test=is_test, enabled=enabled)
    assert error is None, error
    return findings


def ids_for(code, **kwargs):
    return [f.rule_id for f in findings_for(code, **kwargs)]


class TestEvalExec(unittest.TestCase):
    def test_eval_fires(self):
        self.assertIn("CS-001", ids_for("x = eval(user_input)\n"))

    def test_literal_eval_clean(self):
        self.assertNotIn("CS-001", ids_for("import ast\nx = ast.literal_eval(user_input)\n"))

    def test_exec_fires(self):
        self.assertIn("CS-002", ids_for("exec(code_string)\n"))

    def test_no_exec_clean(self):
        self.assertEqual(ids_for("print('hello')\n"), [])


class TestPickle(unittest.TestCase):
    def test_pickle_loads_fires(self):
        self.assertIn("CS-003", ids_for("import pickle\ndata = pickle.loads(blob)\n"))

    def test_pickle_alias_fires(self):
        self.assertIn("CS-003", ids_for("import pickle as pk\ndata = pk.loads(blob)\n"))

    def test_from_import_fires(self):
        self.assertIn("CS-003", ids_for("from pickle import loads\ndata = loads(blob)\n"))

    def test_json_clean(self):
        self.assertNotIn("CS-003", ids_for("import json\ndata = json.loads(blob)\n"))


class TestSubprocess(unittest.TestCase):
    def test_shell_true_fires(self):
        self.assertIn("CS-004", ids_for("import subprocess\nsubprocess.run(cmd, shell=True)\n"))

    def test_shell_false_clean(self):
        self.assertNotIn("CS-004", ids_for("import subprocess\nsubprocess.run(['ls', d], shell=False)\n"))

    def test_no_shell_kwarg_clean(self):
        self.assertNotIn("CS-004", ids_for("import subprocess\nsubprocess.run(['ls'])\n"))

    def test_from_import_shell_true_fires(self):
        self.assertIn("CS-004", ids_for("from subprocess import run\nrun(cmd, shell=True)\n"))

    def test_os_system_fires(self):
        self.assertIn("CS-012", ids_for("import os\nos.system('ls ' + d)\n"))

    def test_os_path_clean(self):
        self.assertNotIn("CS-012", ids_for("import os\np = os.path.join('a', 'b')\n"))


class TestHardcodedSecret(unittest.TestCase):
    def test_password_assignment_fires(self):
        self.assertIn("CS-005", ids_for("password = 'hunter2secret'\n"))

    def test_api_key_fires_and_is_masked(self):
        findings = findings_for("API_KEY = 'sk-live-1234567890'\n")
        secret = [f for f in findings if f.rule_id == "CS-005"]
        self.assertEqual(len(secret), 1)
        self.assertNotIn("1234567890", secret[0].line_text)
        self.assertNotIn("1234567890", secret[0].evidence)

    def test_env_lookup_clean(self):
        self.assertNotIn("CS-005", ids_for("import os\npassword = os.environ.get('PW')\n"))

    def test_placeholder_clean(self):
        self.assertNotIn("CS-005", ids_for("password = 'changeme'\n"))

    def test_short_value_clean(self):
        self.assertNotIn("CS-005", ids_for("api_key = 'abc'\n"))

    def test_keyword_argument_fires(self):
        self.assertIn("CS-005", ids_for("connect(password='s3cret-value')\n"))

    def test_non_secret_name_clean(self):
        self.assertNotIn("CS-005", ids_for("username = 'cyberboy50'\n"))


class TestBareExceptAndAssert(unittest.TestCase):
    def test_bare_except_fires(self):
        code = "try:\n    risky()\nexcept:\n    pass\n"
        self.assertIn("CS-006", ids_for(code))

    def test_typed_except_clean(self):
        code = "try:\n    risky()\nexcept ValueError:\n    pass\n"
        self.assertNotIn("CS-006", ids_for(code))

    def test_assert_in_source_fires(self):
        self.assertIn("CS-007", ids_for("def f(x):\n    assert x > 0\n    return x\n"))

    def test_assert_in_test_file_clean(self):
        self.assertNotIn("CS-007", ids_for("def test_f():\n    assert 1 == 1\n", is_test=True))


class TestInsecureRandom(unittest.TestCase):
    def test_token_function_fires(self):
        code = "import random\n\ndef make_token():\n    return ''.join(random.choice('abc') for _ in range(8))\n"
        self.assertIn("CS-008", ids_for(code))

    def test_token_assignment_fires(self):
        self.assertIn("CS-008", ids_for("import random\nsession_token = random.getrandbits(64)\n"))

    def test_dice_roll_clean(self):
        self.assertNotIn("CS-008", ids_for("import random\ndice = random.randint(1, 6)\n"))

    def test_secrets_module_clean(self):
        code = "import secrets\n\ndef make_token():\n    return secrets.token_hex(16)\n"
        self.assertNotIn("CS-008", ids_for(code))


class TestSqlFormatting(unittest.TestCase):
    def test_fstring_sql_fires(self):
        code = "def f(cur, name):\n    cur.execute(f\"SELECT * FROM t WHERE n = '{name}'\")\n"
        self.assertIn("CS-009", ids_for(code))

    def test_percent_sql_fires(self):
        code = "def f(cur, name):\n    cur.execute('SELECT * FROM t WHERE n = %s' % name)\n"
        self.assertIn("CS-009", ids_for(code))

    def test_format_sql_fires(self):
        code = "def f(cur, name):\n    cur.execute('SELECT * FROM t WHERE n = {}'.format(name))\n"
        self.assertIn("CS-009", ids_for(code))

    def test_parameterised_clean(self):
        code = "def f(cur, name):\n    cur.execute('SELECT * FROM t WHERE n = ?', (name,))\n"
        self.assertNotIn("CS-009", ids_for(code))


class TestWeakHashAndYaml(unittest.TestCase):
    def test_md5_fires(self):
        self.assertIn("CS-010", ids_for("import hashlib\nh = hashlib.md5(data)\n"))

    def test_sha1_fires(self):
        self.assertIn("CS-010", ids_for("import hashlib\nh = hashlib.sha1(data)\n"))

    def test_sha256_clean(self):
        self.assertNotIn("CS-010", ids_for("import hashlib\nh = hashlib.sha256(data)\n"))

    def test_yaml_load_fires(self):
        self.assertIn("CS-011", ids_for("import yaml\nd = yaml.load(text)\n"))

    def test_yaml_safe_load_clean(self):
        self.assertNotIn("CS-011", ids_for("import yaml\nd = yaml.safe_load(text)\n"))

    def test_yaml_safeloader_clean(self):
        self.assertNotIn("CS-011", ids_for("import yaml\nd = yaml.load(text, Loader=yaml.SafeLoader)\n"))


class TestTlsVerify(unittest.TestCase):
    def test_verify_false_fires(self):
        self.assertIn("CS-013", ids_for("import requests\nr = requests.get(url, verify=False)\n"))

    def test_verify_true_clean(self):
        self.assertNotIn("CS-013", ids_for("import requests\nr = requests.get(url, verify=True)\n"))

    def test_no_verify_clean(self):
        self.assertNotIn("CS-013", ids_for("import requests\nr = requests.get(url)\n"))


class TestRuleEngine(unittest.TestCase):
    def test_all_rules_registered(self):
        self.assertEqual(len(RULES), 13)
        for number in range(1, 14):
            self.assertIn(f"CS-{number:03d}", RULES)

    def test_enabled_filter(self):
        code = "x = eval(a)\npassword = 'hunter2secret'\n"
        self.assertEqual(ids_for(code, enabled={"CS-001"}), ["CS-001"])

    def test_finding_has_location_and_evidence(self):
        findings = findings_for("x = 1\ny = eval(a)\n")
        self.assertEqual(findings[0].line, 2)
        self.assertTrue(findings[0].evidence)
        self.assertEqual(findings[0].severity, "critical")

    def test_syntax_error_reported_not_raised(self):
        findings, error = scan_source("def broken(:\n", "bad.py")
        self.assertEqual(findings, [])
        self.assertIsNotNone(error)

    def test_clean_code_no_findings(self):
        code = "def add(a, b):\n    return a + b\n"
        self.assertEqual(ids_for(code), [])


if __name__ == "__main__":
    unittest.main()
