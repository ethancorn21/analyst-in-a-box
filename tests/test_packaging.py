import contextlib
import importlib.metadata
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from harness import assets, doctor
from harness.__main__ import main, program_name
from harness.box_session import AnalystBox, NotFound
from harness.http_server import ROUTES
from harness.mcp_server import McpServer
from harness.runner import git_commit
from tests.test_box_mcp_http import ROOT, TIMEOUT, ask, raw_box, read, rpc, serving

SECRET = "do-not-print-this-value"
CHECKS = ["python", "runtime files", "SKILL.md size", "close gates", "openapi", "mcp", "discovery"]
REFERENCES = {"connectors": assets.CONNECTORS, "examples": assets.EXAMPLES}
PRIVATE = ("config/models.local.json", "config/policy.local.yaml", "config/adapter_contract.md")


def setuptools_reads_pyproject():
    try:
        return int(importlib.metadata.version("setuptools").split(".")[0]) >= 61
    except importlib.metadata.PackageNotFoundError:
        return False


def run_doctor(*argv):
    with contextlib.redirect_stdout(io.StringIO()) as out:
        code = main(["doctor", *argv])
    return code, out.getvalue()


def outside(site, *command):
    with tempfile.TemporaryDirectory() as elsewhere:
        done = subprocess.run([sys.executable, *command], cwd=elsewhere, env={**os.environ, "PYTHONPATH": site, "SPLUNK_TOKEN": SECRET}, capture_output=True, text=True, timeout=TIMEOUT)
        return done, os.listdir(elsewhere)


def copy_repository(folder):
    shutil.copy(os.path.join(ROOT, "pyproject.toml"), folder)
    for name in ("harness", "adapters"):
        shutil.copytree(os.path.join(ROOT, name), os.path.join(folder, name), ignore=shutil.ignore_patterns("__pycache__"))
    for name in assets.RUNTIME_ASSETS:
        os.makedirs(os.path.dirname(os.path.join(folder, name)), exist_ok=True)
        shutil.copy(os.path.join(ROOT, name), os.path.join(folder, name))
    for name in PRIVATE:
        with open(os.path.join(folder, name), "w", encoding="utf-8") as handle:
            handle.write("{}")


class AssetTests(unittest.TestCase):
    def test_every_asset_is_found_in_a_checkout(self):
        self.assertTrue(assets.in_checkout())
        for name in assets.RUNTIME_ASSETS:
            self.assertEqual(assets.read_asset(name), read(os.path.join(ROOT, *name.split("/"))))

    def test_pyproject_ships_exactly_the_runtime_assets_and_both_commands(self):
        project = read(os.path.join(ROOT, "pyproject.toml"))
        shipped = re.search(r'(?s)^"harness\._assets" = \[(.*?)^\]', project, re.M).group(1)
        self.assertEqual(sorted(re.findall(r'"([^"]+)"', shipped)), sorted(assets.RUNTIME_ASSETS))
        for line in ('analyst-in-a-box = "harness.__main__:main"', 'soc-box = "harness.__main__:main"', "dependencies = []"):
            self.assertIn(line, project.splitlines())

    def test_the_skill_fits_a_web_fetcher(self):
        self.assertEqual(assets.SKILL_BYTES, 20_000)
        self.assertLessEqual(len(read(os.path.join(ROOT, "SKILL.md")).encode("utf-8")), 20_000)

    def test_every_prompt_in_the_repository_is_shipped(self):
        self.assertEqual(sorted(assets.PROMPTS), sorted(f"prompts/{name}" for name in os.listdir(os.path.join(ROOT, "prompts"))))

    def test_an_installed_package_reads_its_bundle_and_the_working_directory(self):
        with tempfile.TemporaryDirectory() as bundle, mock.patch.object(assets, "BUNDLE", bundle):
            self.assertFalse(assets.in_checkout())
            self.assertEqual(assets.asset_path(assets.SKILL), os.path.join(ROOT, "harness", "_assets", "SKILL.md"))
            self.assertEqual(assets.user_path("config/adapter_contract.md"), os.path.join("config", "adapter_contract.md"))
            self.assertIsNone(git_commit(ROOT))
            with self.assertRaises(NotFound):
                AnalystBox().instructions()

    def test_a_local_file_wins_over_the_shipped_one(self):
        with tempfile.TemporaryDirectory() as folder, mock.patch.object(assets, "user_path", lambda name: os.path.join(folder, os.path.basename(name))):
            self.assertEqual(assets.user_or_bundled("config/models.local.json", assets.MODELS), assets.asset_path(assets.MODELS))
            own = os.path.join(folder, "models.local.json")
            with open(own, "w", encoding="utf-8") as handle:
                handle.write("{}")
            self.assertEqual(assets.user_or_bundled("config/models.local.json", assets.MODELS), own)

    def test_help_names_the_command_that_was_typed(self):
        for typed, shown in (("/x/bin/analyst-in-a-box", "analyst-in-a-box"), ("soc-box.exe", "soc-box"), ("/x/harness/__main__.py", "python3 -m harness")):
            with mock.patch.object(sys, "argv", [typed]):
                self.assertEqual(program_name(), shown)


@unittest.skipUnless(setuptools_reads_pyproject(), "setuptools 61 or later is not installed")
class BuiltPackageTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.folder = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.folder.cleanup)
        source, cls.site = os.path.join(cls.folder.name, "source"), os.path.join(cls.folder.name, "site")
        os.mkdir(source)
        copy_repository(source)
        done = subprocess.run([sys.executable, "-c", "from setuptools import setup; setup()", "-q", "build", "--build-lib", cls.site], cwd=source, capture_output=True, text=True, timeout=TIMEOUT)
        if done.returncode:
            raise AssertionError(done.stderr)

    def test_it_holds_the_assets_and_no_private_file(self):
        bundle = os.path.join(self.site, "harness", "_assets")
        found = {os.path.relpath(os.path.join(folder, name), bundle).replace(os.sep, "/") for folder, _, names in os.walk(bundle) for name in names}
        self.assertEqual(found, set(assets.RUNTIME_ASSETS))

    def test_doctor_passes_far_from_the_repository_and_writes_nothing(self):
        done, left = outside(self.site, "-m", "harness", "doctor", "--json")
        report = json.loads(done.stdout)
        self.assertEqual((done.returncode, report["ok"], report["source"], left), (0, True, "installed package", []), done.stdout + done.stderr)
        self.assertIn(os.path.join("harness", "_assets"), report["checks"][1]["detail"])
        self.assertIn("Splunk", report["checks"][-1]["detail"])
        self.assertNotIn(SECRET, done.stdout + done.stderr)


class DoctorTests(unittest.TestCase):
    def test_text(self):
        with mock.patch.dict(os.environ, {"SPLUNK_TOKEN": SECRET}, clear=True):
            code, out = run_doctor()
        self.assertEqual((code, out.count("  PASS  "), out.count("FAIL")), (0, len(CHECKS), 0), out)
        self.assertIn("Splunk", out)
        self.assertNotIn(SECRET, out)

    def test_json(self):
        with mock.patch.dict(os.environ, {}, clear=True):
            code, out = run_doctor("--json")
        report = json.loads(out)
        self.assertEqual((code, report["ok"], report["source"], [check["name"] for check in report["checks"]]), (0, True, "checkout", CHECKS))

    def failures(self):
        report = doctor.examine([])
        self.assertIs(report["ok"], False)
        self.assertEqual([check["name"] for check in report["checks"]], CHECKS)
        return {check["name"]: check["detail"] for check in report["checks"] if not check["passed"]}

    def test_one_failure_exits_1_and_the_other_checks_still_run(self):
        with mock.patch.object(assets, "SKILL_BYTES", 100):
            self.assertEqual(set(self.failures()), {"SKILL.md size"})
            code, out = run_doctor()
        self.assertEqual((code, out.count("  FAIL  "), out.count("  PASS  ")), (1, 1, len(CHECKS) - 1))

    def test_missing_files_are_named(self):
        with tempfile.TemporaryDirectory() as empty, mock.patch.object(assets, "asset_root", lambda: empty):
            failures = self.failures()
        self.assertEqual(set(failures), {"runtime files", "SKILL.md size", "close gates"})
        for name in assets.RUNTIME_ASSETS:
            self.assertIn(name, failures["runtime files"])

    def test_gates_that_let_everything_through_or_nothing_are_caught(self):
        for action, failed in (("auto_close", []), ("escalate_human", ["execution_integrity"])):
            with mock.patch.object(doctor, "gate_payload", lambda *given, **settings: {"action": action, "failed": failed, "reasons": ["x"]}):
                self.assertEqual(set(self.failures()), {"close gates"})

    def test_too_many_operations_and_an_old_python_are_caught(self):
        with mock.patch.object(doctor, "MAX_OPERATIONS", 29), mock.patch.object(doctor, "MIN_PYTHON", (99, 0)):
            self.assertEqual(set(self.failures()), {"python", "openapi"})


class ReferenceTests(unittest.TestCase):
    def test_http_serves_them_outside_the_openapi_document(self):
        with serving(raw_box(), token="t") as server:
            for name, path in REFERENCES.items():
                status, text, headers = ask(server, "GET", f"/references/{name}.md")
                self.assertEqual((status, headers.get_content_type(), text), (200, "text/markdown", read(os.path.join(ROOT, path))))
            paths = ask(server, "GET", "/openapi.json")[1]["paths"]
        self.assertFalse([path for path in paths if path.startswith("/references")])
        self.assertLessEqual(sum(len(methods) for methods in paths.values()), 30)
        self.assertLessEqual(sum(route.in_openapi for route in ROUTES), 30)

    def test_mcp_serves_them_as_resources(self):
        server = McpServer(AnalystBox())
        listed = {resource["uri"] for resource in server.answer(rpc("resources/list"))["result"]["resources"]}
        for name, path in REFERENCES.items():
            self.assertIn(f"analyst://{name}", listed)
            found = server.answer(rpc("resources/read", {"uri": f"analyst://{name}"}))["result"]["contents"][0]
            self.assertEqual((found["mimeType"], found["text"]), ("text/markdown", read(os.path.join(ROOT, path))))


if __name__ == "__main__":
    unittest.main()
