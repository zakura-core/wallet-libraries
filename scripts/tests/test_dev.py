"""Behavioral regressions for leases, filtered checks, and source attribution."""
import argparse
import importlib.util
import json
import multiprocessing
import os
from pathlib import Path
import subprocess
import tempfile
import sys
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location("dev", Path(__file__).parents[1] / "dev.py")
dev = importlib.util.module_from_spec(spec)
spec.loader.exec_module(dev)


def acquire(root, ready, release):
    with dev.Lease(Path(root), "test") as lease:
        ready.put(str(lease.path))
        release.get(timeout=10)


class WorkflowTests(unittest.TestCase):
    def test_custom_target_stays_under_build_root_and_tracks_json_changes(self):
        with tempfile.TemporaryDirectory() as root:
            target = Path(root) / "target.json"
            target.write_text('{"arch":"x86_64"}')
            with patch.dict(os.environ, {"CARGO_BUILD_TARGET": str(target)}), patch.object(dev, "capture", return_value="host: x86_64-unknown-linux-gnu"):
                first = dev.build_identity("default", "test")
                self.assertFalse(Path(first).is_absolute())
                self.assertEqual(Path(first).parts[0], "target.json")
                target.write_text('{"arch":"aarch64"}')
                self.assertNotEqual(first, dev.build_identity("default", "test"))

    def test_parallel_owners_reuse_released_directory(self):
        with tempfile.TemporaryDirectory() as root:
            context = multiprocessing.get_context("fork")
            ready, release = context.Queue(), context.Queue()
            child = context.Process(target=acquire, args=(root, ready, release))
            child.start()
            first = Path(ready.get(timeout=10))
            try:
                with dev.Lease(Path(root), "test") as second:
                    self.assertNotEqual(first, second.path)
                release.put(True)
                child.join(timeout=10)
                self.assertEqual(child.exitcode, 0)
                with dev.Lease(Path(root), "test") as reused:
                    self.assertEqual(first, reused.path)
            finally:
                if child.is_alive():
                    child.kill()
                    child.join()

    def test_killed_owner_releases_lease(self):
        with tempfile.TemporaryDirectory() as root:
            context = multiprocessing.get_context("fork")
            ready, release = context.Queue(), context.Queue()
            child = context.Process(target=acquire, args=(root, ready, release))
            child.start()
            first = Path(ready.get(timeout=10))
            child.kill()
            child.join()
            with dev.Lease(Path(root), "test") as reused:
                self.assertEqual(first, reused.path)
                self.assertEqual(json.loads((reused.path / "owner.json").read_text())["pid"], os.getpid())

    def test_child_retains_lease_after_wrapper_exit(self):
        with tempfile.TemporaryDirectory() as root:
            with dev.Lease(Path(root), "test") as owner:
                first = owner.path
                child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"], pass_fds=(owner.lock.fileno(),))
            try:
                with dev.Lease(Path(root), "test") as second:
                    self.assertNotEqual(first, second.path)
            finally:
                child.terminate()
                child.wait(timeout=10)
            with dev.Lease(Path(root), "test") as reused:
                self.assertEqual(first, reused.path)

    def run_filtered(self, listing, states=None, ignored=False, cases=None):
        args = argparse.Namespace(command="test", config="transparent", package=["zakura-client-sqlite"], profile=None, only=None, filter="ledger", exact=False, ignored=ignored, doc=False, cases=cases)
        with tempfile.TemporaryDirectory() as root, patch.dict(os.environ, {"WALLET_LIB_BUILD_ROOT": root, "WALLET_LIB_TARGET_DIR": ""}), patch.object(dev, "build_identity", return_value="test"), patch.object(dev, "source_state", side_effect=states or [{"sha": "a", "inputs": "b"}] * 3), patch.object(dev, "run", side_effect=[subprocess.CompletedProcess([], 0, listing), subprocess.CompletedProcess([], 0)]) as run:
            code = dev.execute(args)
            result = json.loads(next(Path(root).glob("**/last-result.json")).read_text())
            return code, result, run.call_args_list

    def test_empty_selection_fails_without_running_tests(self):
        code, result, calls = self.run_filtered("0 tests, 0 benchmarks\n")
        self.assertEqual(code, 2)
        self.assertEqual(result["status"], "fail")
        self.assertEqual(len(calls), 1)

    def test_selected_tests_run_with_configuration_and_no_dependency_lint(self):
        code, result, calls = self.run_filtered("wallet::ledger: test\n")
        self.assertEqual(code, 0)
        self.assertEqual(len(calls), 2)
        command = calls[1].args[0]
        self.assertIn("orchard,transparent-inputs,test-dependencies,unstable", command)
        self.assertIn("zakura-client-sqlite", command)
        self.assertEqual(result["status"], "pass")

    def test_ignored_tests_run_under_the_lease_with_their_output(self):
        code, result, calls = self.run_filtered("wallet::ledger: test\n", ignored=True)
        self.assertEqual(code, 0)
        self.assertEqual(calls[0].args[0][-3:], ["--", "--list", "--ignored"])
        self.assertEqual(calls[1].args[0][-3:], ["--", "--ignored", "--nocapture"])
        self.assertTrue(calls[1].args[1]["CARGO_TARGET_DIR"].endswith("/0"))
        self.assertEqual(result["status"], "pass")
        with self.assertRaises(SystemExit):
            dev.main(["test", "--ignored"])

    def test_case_count_reaches_the_property_tests(self):
        _, _, calls = self.run_filtered("wallet::ledger: test\n", cases=500)
        self.assertEqual(calls[1].args[1]["PROPTEST_CASES"], "500")
        for argv in (["test", "--cases", "0"], ["check", "--cases", "5"]):
            with self.assertRaises(SystemExit):
                dev.main(argv)

    def test_changed_inputs_invalidate_success(self):
        old, new = {"sha": "a", "inputs": "b"}, {"sha": "a", "inputs": "c"}
        code, result, _ = self.run_filtered("ledger: test\n", [old, old, new])
        self.assertEqual(code, 3)
        self.assertEqual(result["status"], "invalidated")

    def test_documented_and_options_first_orders_parse_the_same_filter(self):
        for argv in (
            ["test", "--config", "transparent", "-p", "zakura-client-sqlite", "transparent_ledger"],
            ["--config", "transparent", "-p", "zakura-client-sqlite", "test", "transparent_ledger"],
        ):
            with patch.object(dev, "execute", return_value=0) as execute:
                self.assertEqual(dev.main(argv), 0)
            args = execute.call_args.args[0]
            self.assertEqual((args.command, args.filter, args.config, args.package), ("test", "transparent_ledger", "transparent", ["zakura-client-sqlite"]))

    def test_facade_requires_explicit_verification(self):
        with self.assertRaisesRegex(ValueError, "exclusive backends"):
            dev.cargo_args(argparse.Namespace(package=["zakura-wallet-lib"], config="default"))

    def test_flat_target_dir_leases_exact_path_without_nesting(self):
        with tempfile.TemporaryDirectory() as root:
            flat = Path(root) / "target"
            with patch.dict(os.environ, {"WALLET_LIB_TARGET_DIR": str(flat)}):
                with dev.open_lease("default", "test") as lease:
                    self.assertEqual(lease.path, flat.resolve())
                    self.assertTrue((flat / "owner.json").is_file())
                    with self.assertRaisesRegex(RuntimeError, "already leased"):
                        with dev.open_lease("default", "test"):
                            pass
                self.assertFalse((flat / "owner.json").exists())

    def test_doc_flag_passes_doc_and_validates_combinations(self):
        args = argparse.Namespace(
            command="test",
            config="zewif",
            package=None,
            profile=None,
            only=None,
            filter=None,
            exact=False,
            ignored=False,
            doc=True,
            cases=None,
        )
        with tempfile.TemporaryDirectory() as root, patch.dict(os.environ, {"WALLET_LIB_TARGET_DIR": root}), patch.object(dev, "source_state", return_value={"sha": "a", "inputs": "b"}), patch.object(dev, "run", return_value=subprocess.CompletedProcess([], 0)) as run:
            code = dev.execute(args)
            self.assertEqual(code, 0)
            self.assertIn("--doc", run.call_args.args[0])
            self.assertEqual(run.call_args.args[1]["CARGO_TARGET_DIR"], str(Path(root).resolve()))
        with self.assertRaises(SystemExit):
            dev.main(["check", "--doc"])
        with self.assertRaises(SystemExit):
            dev.main(["test", "--doc", "--ignored", "foo"])

    def test_build_identity_tracks_target_rustflags_and_profile_debug(self):
        with patch.object(dev, "capture", return_value="host: x86_64-unknown-linux-gnu"):
            with patch.dict(os.environ, {}, clear=True):
                base = dev.build_identity("default", "test")
            with patch.dict(os.environ, {"CARGO_PROFILE_TEST_DEBUG": "line-tables-only"}, clear=True):
                with_debug = dev.build_identity("default", "test")
            with patch.dict(
                os.environ,
                {"CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS": "-C link-arg=-Wl,--as-needed"},
                clear=True,
            ):
                with_target_rustflags = dev.build_identity("default", "test")
        self.assertNotEqual(base, with_debug)
        self.assertNotEqual(base, with_target_rustflags)
        self.assertNotEqual(with_debug, with_target_rustflags)

    def test_unfiltered_verify_rejects_flat_target_dir(self):
        args = argparse.Namespace(
            command="verify",
            config="default",
            package=None,
            profile=None,
            only=None,
            filter=None,
            exact=False,
            ignored=False,
            doc=False,
            cases=None,
        )
        with tempfile.TemporaryDirectory() as root, patch.dict(os.environ, {"WALLET_LIB_TARGET_DIR": root}):
            with self.assertRaisesRegex(ValueError, "WALLET_LIB_TARGET_DIR"):
                dev.execute(args)


if __name__ == "__main__":
    unittest.main()
