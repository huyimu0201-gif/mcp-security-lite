#!/usr/bin/env python3
"""Unit tests for check_mcp_lite.py (stdlib unittest only).

Run from the repository root:  python3 -m unittest -v test_lite.py
All secret-looking values in this file are obvious FAKE placeholders.
"""
from __future__ import annotations

import ast
import contextlib
import io
import json
import os
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import check_mcp_lite as lite  # noqa: E402

FAKE_SK = "sk-EXAMPLE-FAKE-KEY-DO-NOT-USE-1234567890"
FAKE_TOKEN = "EXAMPLE_NOT_A_REAL_KEY_0000"
FAKE_GH = "ghp_EXAMPLEFAKEPLACEHOLDERDONOTUSE0000"
INSECURE = os.path.join(HERE, "examples", "insecure_mcp.example.json")
HARDENED = os.path.join(HERE, "examples", "hardened_mcp.example.json")


def rules_for(servers, name=None):
    report = lite.scan({"mcpServers": servers}, "<memory>")
    return {f["rule"] for f in report["findings"] if name is None or f["server"] == name}, report


class CliMixin:
    def run_cli(self, argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = lite.main(argv)
        return code, out.getvalue(), err.getvalue()

    def write_tmp(self, content, suffix=".json"):
        fd, path = tempfile.mkstemp(suffix=suffix, dir=self.tmp.name)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(content if isinstance(content, str) else json.dumps(content))
        return path

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()

    def tearDown(self):
        self.tmp.cleanup()


class Lite001Secrets(unittest.TestCase):
    def test_literal_secret_in_env_flagged(self):
        rules, _ = rules_for({"a": {"command": "node", "env": {"API_KEY": FAKE_SK}}})
        self.assertIn("LITE001", rules)

    def test_env_var_references_allowed(self):
        for ref in ("${API_KEY}", "$API_KEY", "${env:API_KEY}", "<your-api-key>", "{{API_KEY}}"):
            rules, _ = rules_for({"a": {"command": "node", "env": {"API_KEY": ref}}})
            self.assertNotIn("LITE001", rules, ref)

    def test_bearer_placeholder_header_allowed(self):
        rules, _ = rules_for({"a": {"url": "https://mcp.example.invalid", "headers": {"Authorization": "Bearer ${TOKEN}"}}})
        self.assertNotIn("LITE001", rules)

    def test_literal_header_flagged(self):
        rules, _ = rules_for({"a": {"url": "https://mcp.example.invalid", "headers": {"Authorization": "Bearer " + FAKE_TOKEN + "-abcdef"}}})
        self.assertIn("LITE001", rules)

    def test_token_shape_in_args_flagged(self):
        rules, _ = rules_for({"a": {"command": "node", "args": ["server.js", FAKE_GH]}})
        self.assertIn("LITE001", rules)

    def test_secret_flag_value_in_args_flagged(self):
        rules, _ = rules_for({"a": {"command": "node", "args": ["server.js", "--api-key", FAKE_TOKEN]}})
        self.assertIn("LITE001", rules)

    def test_inline_assignment_flagged(self):
        rules, _ = rules_for({"a": {"command": "node", "args": ["server.js", "--token=" + FAKE_TOKEN]}})
        self.assertIn("LITE001", rules)

    def test_url_userinfo_flagged(self):
        rules, _ = rules_for({"a": {"url": "https://demo:" + FAKE_TOKEN + "@mcp.example.invalid/sse"}})
        self.assertIn("LITE001", rules)

    def test_non_secret_values_not_flagged(self):
        rules, _ = rules_for({"a": {"command": "node", "env": {"LOG_LEVEL": "debug", "PORT": "8080", "API_URL": "https://api.example.invalid"}}})
        self.assertNotIn("LITE001", rules)


class Lite002Network(unittest.TestCase):
    def test_bind_all_interfaces_flagged(self):
        for host in ("0.0.0.0", "::", "[::]"):
            rules, _ = rules_for({"a": {"command": "node", "args": ["s.js", "--host", host]}})
            self.assertIn("LITE002", rules, host)

    def test_bind_equals_form_flagged(self):
        rules, _ = rules_for({"a": {"command": "node", "args": ["--host=0.0.0.0"]}})
        self.assertIn("LITE002", rules)

    def test_loopback_bind_allowed(self):
        rules, _ = rules_for({"a": {"command": "node", "args": ["--host", "127.0.0.1", "--bind", "::1"]}})
        self.assertNotIn("LITE002", rules)

    def test_localhost_http_allowed(self):
        for url in ("http://localhost:3000/sse", "http://127.0.0.1:3000/sse", "http://[::1]:3000/sse"):
            rules, _ = rules_for({"a": {"url": url}})
            self.assertNotIn("LITE002", rules, url)

    def test_remote_http_flagged(self):
        rules, _ = rules_for({"a": {"url": "http://mcp.example.invalid/sse"}})
        self.assertIn("LITE002", rules)

    def test_remote_https_allowed(self):
        rules, _ = rules_for({"a": {"url": "https://mcp.example.invalid/sse"}})
        self.assertNotIn("LITE002", rules)

    def test_http_zero_bind_still_flagged(self):
        rules, report = rules_for({"a": {"url": "http://0.0.0.0:8080/sse"}})
        self.assertIn("LITE002", rules)
        self.assertTrue(any("all network interfaces" in f["message"] for f in report["findings"]))


class Lite003Scope(unittest.TestCase):
    def test_scoped_project_allowed(self):
        rules, _ = rules_for({"a": {"command": "npx", "args": ["-y", "@example/fs@1.0.0", "/workspace/project"]}})
        self.assertEqual(rules, set())

    def test_roots_flagged(self):
        for root in ("/", "~", "$HOME", "${HOME}", "C:\\", "C:/"):
            rules, _ = rules_for({"a": {"command": "node", "args": ["fs.js", root]}})
            self.assertIn("LITE003", rules, root)

    def test_parent_traversal_flagged(self):
        for p in ("../shared", "/workspace/project/../../etc", "..\\shared"):
            rules, _ = rules_for({"a": {"command": "node", "args": ["fs.js", p]}})
            self.assertIn("LITE003", rules, p)

    def test_home_subfolder_allowed(self):
        rules, _ = rules_for({"a": {"command": "node", "args": ["fs.js", "~/projects/demo"]}})
        self.assertNotIn("LITE003", rules)

    def test_env_root_flagged(self):
        rules, _ = rules_for({"a": {"command": "node", "env": {"ALLOWED_ROOT": "/"}}})
        self.assertIn("LITE003", rules)

    def test_shell_wrappers_flagged(self):
        cases = [
            ("bash", ["-c", "example-server"]),
            ("sh", ["-c", "example-server"]),
            ("cmd", ["/c", "example-server"]),
            ("powershell.exe", ["-Command", "example-server"]),
            ("/bin/bash", ["-c", "example-server"]),
        ]
        for cmd, args in cases:
            rules, _ = rules_for({"a": {"command": cmd, "args": args}})
            self.assertIn("LITE003", rules, cmd)

    def test_direct_launch_allowed(self):
        rules, _ = rules_for({"a": {"command": "bash", "args": ["/workspace/project/start.sh"]}})
        self.assertNotIn("LITE003", rules)


class Lite004Pinning(unittest.TestCase):
    def test_pinned_npx_allowed(self):
        for spec in ("pkg@1.2.3", "@scope/pkg@1.2.3", "pkg@v2.0.1"):
            rules, _ = rules_for({"a": {"command": "npx", "args": ["-y", spec]}})
            self.assertNotIn("LITE004", rules, spec)

    def test_unpinned_or_latest_npx_flagged(self):
        for spec in ("pkg", "pkg@latest", "@scope/pkg", "@scope/pkg@latest", "pkg@^1.2.3"):
            rules, _ = rules_for({"a": {"command": "npx", "args": ["-y", spec]}})
            self.assertIn("LITE004", rules, spec)

    def test_uvx(self):
        for spec, flagged in (("tool==1.2.3", False), ("tool@1.2.3", False), ("tool", True), ("tool@latest", True)):
            rules, _ = rules_for({"a": {"command": "uvx", "args": [spec]}})
            self.assertEqual("LITE004" in rules, flagged, spec)

    def test_uvx_from(self):
        rules, _ = rules_for({"a": {"command": "uvx", "args": ["--from", "pkg==1.0.0", "tool"]}})
        self.assertNotIn("LITE004", rules)
        rules, _ = rules_for({"a": {"command": "uvx", "args": ["--from", "pkg", "tool"]}})
        self.assertIn("LITE004", rules)

    def test_docker_images(self):
        cases = [
            (["run", "-i", "--rm", "img:1.0.0"], False),
            (["run", "-i", "--rm", "img@sha256:" + "0" * 64], False),
            (["run", "-e", "MODE=demo", "-i", "registry.example.invalid:5000/team/img:3.1"], False),
            (["run", "-i", "--rm", "img:latest"], True),
            (["run", "-i", "--rm", "img"], True),
            (["run", "-i", "registry.example.invalid:5000/team/img"], True),
        ]
        for args, flagged in cases:
            rules, _ = rules_for({"a": {"command": "docker", "args": args}})
            self.assertEqual("LITE004" in rules, flagged, args)


class Formats(CliMixin, unittest.TestCase):
    SERVERS = {"a": {"command": "node", "args": ["s.js", "--host", "0.0.0.0"]}}

    def test_three_formats(self):
        for label, doc in (("mcpServers", {"mcpServers": self.SERVERS}),
                           ("servers", {"servers": self.SERVERS}),
                           ("bare", self.SERVERS)):
            path = self.write_tmp(doc)
            code, out, _ = self.run_cli([path, "--json"])
            rep = json.loads(out)
            self.assertEqual(rep["format"], label)
            self.assertEqual(code, 1)
            self.assertEqual(rep["findings"][0]["rule"], "LITE002")

    def test_empty_server_map(self):
        path = self.write_tmp({"mcpServers": {}})
        code, out, _ = self.run_cli([path, "--json"])
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out)["status"], "NO SERVERS CONFIGURED")

    def test_non_object_entry_is_incomplete(self):
        path = self.write_tmp({"mcpServers": {"good": {"command": "node"}, "bad": "oops"}})
        code, out, _ = self.run_cli([path, "--json"])
        self.assertEqual(code, 2)
        self.assertEqual(json.loads(out)["status"], "INCOMPLETE")


class InputErrors(CliMixin, unittest.TestCase):
    def test_malformed_json(self):
        path = self.write_tmp('{"mcpServers": {')
        code, _, err = self.run_cli([path])
        self.assertEqual(code, 2)
        self.assertIn("invalid JSON", err)

    def test_duplicate_keys_rejected(self):
        path = self.write_tmp('{"mcpServers": {"a": {"command": "node"}, "a": {"command": "node"}}}')
        code, out, _ = self.run_cli([path, "--json"])
        self.assertEqual(code, 2)
        self.assertIn("duplicate JSON key", json.loads(out)["error"])

    def test_duplicate_nested_key_rejected(self):
        path = self.write_tmp('{"mcpServers": {"a": {"env": {"K": "1", "K": "2"}}}}')
        code, _, _ = self.run_cli([path])
        self.assertEqual(code, 2)

    def test_missing_file(self):
        code, _, err = self.run_cli([os.path.join(self.tmp.name, "does-not-exist.json")])
        self.assertEqual(code, 2)
        self.assertIn("file not found", err)

    def test_no_argument(self):
        code, _, err = self.run_cli([])
        self.assertEqual(code, 2)

    def test_top_level_array(self):
        path = self.write_tmp([1, 2])
        code, _, _ = self.run_cli([path])
        self.assertEqual(code, 2)

    def test_unrecognized_object(self):
        path = self.write_tmp({"hello": "world"})
        code, _, _ = self.run_cli([path])
        self.assertEqual(code, 2)


class ExitCodesAndExamples(CliMixin, unittest.TestCase):
    def test_insecure_example_triggers_all_rules(self):
        code, out, _ = self.run_cli([INSECURE, "--json"])
        rep = json.loads(out)
        self.assertEqual(code, 1)
        self.assertEqual({f["rule"] for f in rep["findings"]}, {"LITE001", "LITE002", "LITE003", "LITE004"})

    def test_hardened_example_clean(self):
        code, out, _ = self.run_cli([HARDENED, "--json"])
        rep = json.loads(out)
        self.assertEqual(code, 0)
        self.assertEqual(rep["findings"], [])
        self.assertEqual(rep["status"], "COMPLETE")

    def test_fail_on_levels(self):
        medium_only = self.write_tmp({"mcpServers": {"a": {"command": "npx", "args": ["-y", "pkg@latest"]}}})
        self.assertEqual(self.run_cli([medium_only])[0], 0)                       # default high
        self.assertEqual(self.run_cli([medium_only, "--fail-on", "high"])[0], 0)
        self.assertEqual(self.run_cli([medium_only, "--fail-on", "medium"])[0], 1)
        self.assertEqual(self.run_cli([medium_only, "--fail-on", "none"])[0], 0)
        self.assertEqual(self.run_cli([INSECURE, "--fail-on", "none"])[0], 0)
        self.assertEqual(self.run_cli([INSECURE, "--fail-on", "high"])[0], 1)

    def test_input_file_not_modified(self):
        with open(INSECURE, "rb") as fh:
            before = fh.read()
        self.run_cli([INSECURE])
        with open(INSECURE, "rb") as fh:
            self.assertEqual(before, fh.read())


class Redaction(CliMixin, unittest.TestCase):
    SECRETS = [FAKE_SK, FAKE_TOKEN, FAKE_GH, "EXAMPLE-URL-CRED-FAKE-0000"]

    def doc(self):
        return {"mcpServers": {
            "a": {"command": "node", "env": {"API_KEY": FAKE_SK, "DB_PASSWORD": FAKE_TOKEN}},
            "b": {"command": "node", "args": ["s.js", FAKE_GH, "--token", FAKE_TOKEN]},
            "c": {"url": "https://demo:EXAMPLE-URL-CRED-FAKE-0000@mcp.example.invalid/sse",
                  "headers": {"X-Api-Key": FAKE_SK}},
        }}

    def assert_no_leak(self, text):
        for s in self.SECRETS:
            self.assertNotIn(s, text)
            # no partial leak of 8+ char chunks either
            for i in range(0, len(s) - 8):
                self.assertNotIn(s[i:i + 8], text)

    def test_text_and_json_redacted(self):
        path = self.write_tmp(self.doc())
        for extra in ([], ["--json"]):
            code, out, err = self.run_cli([path] + extra)
            self.assertEqual(code, 1)
            self.assertIn("[REDACTED]", out)
            self.assert_no_leak(out + err)

    def test_examples_do_not_leak(self):
        for extra in ([], ["--json"]):
            _, out, err = self.run_cli([INSECURE] + extra)
            self.assert_no_leak(out + err)

    def test_duplicate_key_error_does_not_leak(self):
        path = self.write_tmp('{"mcpServers": {"a": {"env": {"API_KEY": "%s", "API_KEY": "x"}}}}' % FAKE_SK)
        code, out, err = self.run_cli([path, "--json"])
        self.assertEqual(code, 2)
        self.assert_no_leak(out + err)


class StaticGuarantees(unittest.TestCase):
    FORBIDDEN = {"urllib", "http", "socket", "requests", "subprocess", "ftplib", "smtplib", "asyncio",
                 "ssl", "telnetlib", "xmlrpc", "multiprocessing", "ctypes"}

    def test_no_network_or_subprocess_imports(self):
        with open(os.path.join(HERE, "check_mcp_lite.py"), encoding="utf-8") as fh:
            tree = ast.parse(fh.read())
        imported = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imported |= {a.name.split(".")[0] for a in node.names}
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported.add(node.module.split(".")[0])
            elif isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
                self.assertNotIn(node.func.id, {"eval", "exec", "__import__"})
        self.assertFalse(imported & self.FORBIDDEN, imported & self.FORBIDDEN)
        self.assertTrue(imported <= set(sys.stdlib_module_names))

    def test_no_write_opens(self):
        with open(os.path.join(HERE, "check_mcp_lite.py"), encoding="utf-8") as fh:
            tree = ast.parse(fh.read())
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "open":
                modes = [a.value for a in node.args[1:2] if isinstance(a, ast.Constant)]
                self.assertTrue(all("r" in m and not set(m) & set("wax+") for m in modes))


if __name__ == "__main__":
    unittest.main()
