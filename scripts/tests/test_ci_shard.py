"""Unit tests for build-once CI sharding."""
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

SCRIPTS_DIR = Path(__file__).parents[1]
REPO_ROOT = SCRIPTS_DIR.parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import ci_shard  # noqa: E402
import dev  # noqa: E402


def artifact_line(name: str, executable: str | None, *, is_test: bool) -> str:
    return json.dumps(
        {
            "reason": "compiler-artifact",
            "manifest_path": str(REPO_ROOT / "zakura/pq-keys/Cargo.toml"),
            "profile": {"test": is_test},
            "target": {"name": name},
            "executable": executable,
        }
    )


class ShardTests(unittest.TestCase):
    def test_parse_terse_test_list_and_libtest_counts(self):
        output = "wallet::b: test\nwallet::a: test\nbench::x: benchmark\n2 tests, 1 benchmark\n"
        self.assertEqual(ci_shard.parse_terse_test_list(output), ["wallet::a", "wallet::b"])
        self.assertEqual(
            ci_shard.parse_libtest_counts("test result: ok. 12 passed; 0 failed; 3 ignored; 0 measured"),
            (12, 0, 3),
        )
        self.assertIsNone(ci_shard.parse_libtest_counts("no summary"))

    def test_parse_shard_spec_validation(self):
        self.assertEqual(ci_shard.parse_shard_spec("1/4"), (1, 4))
        self.assertEqual(ci_shard.parse_shard_spec("4/4"), (4, 4))
        for bad in ("0/4", "5/4", "1/0", "1", "a/b", "1/2/3"):
            with self.assertRaises(ValueError, msg=bad):
                ci_shard.parse_shard_spec(bad)

    def test_select_shard_tests_is_complete_disjoint_and_balanced(self):
        binaries = [
            {"binary": "sqlite-aaa", "tests": [f"wallet::a::t{i:03d}" for i in range(41)]},
            {"binary": "backend-bbb", "tests": [f"sync::t{i:02d}" for i in range(13)]},
        ]
        expected = {(b["binary"], t) for b in binaries for t in b["tests"]}
        for total in (1, 2, 3, 4, 7):
            seen: set[tuple[str, str]] = set()
            counts = []
            for idx in range(1, total + 1):
                assigned = ci_shard.select_shard_tests(binaries, idx, total)
                items = {(entry["binary"], t) for entry, names in assigned for t in names}
                self.assertTrue(seen.isdisjoint(items))
                seen |= items
                counts.append(len(items))
            self.assertEqual(seen, expected)
            self.assertLessEqual(max(counts) - min(counts), 1)

    def test_extract_test_artifacts_keeps_only_test_executables(self):
        lines = "\n".join(
            [
                artifact_line("cli", "/tmp/debug/cli", is_test=False),
                artifact_line("zakura_pq_keys", "/tmp/debug/deps/zakura_pq_keys-1234", is_test=True),
                artifact_line("lib_no_exe", None, is_test=True),
            ]
        )
        artifacts = ci_shard.extract_test_artifacts(lines, REPO_ROOT)
        self.assertEqual(
            artifacts,
            [{"executable": "/tmp/debug/deps/zakura_pq_keys-1234", "target": "zakura_pq_keys", "manifest_dir": "zakura/pq-keys"}],
        )

    def test_run_libtest_verifies_counts_and_argv_limit(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake_bin = Path(tmp) / "fake_test"
            fake_bin.write_text("#!/bin/sh\necho 'test result: ok. 0 passed; 0 failed; 0 ignored;'\n")
            fake_bin.chmod(0o755)
            self.assertEqual(ci_shard.run_libtest(fake_bin, ["a", "b"], Path(tmp), {}), 2)

            fake_bin.write_text("#!/bin/sh\necho 'test result: ok. 1 passed; 0 failed; 1 ignored;'\n")
            self.assertEqual(ci_shard.run_libtest(fake_bin, ["a", "b"], Path(tmp), {}), 0)

            with patch.object(ci_shard, "MAX_ARGV_BYTES", 8):
                with self.assertRaisesRegex(ValueError, "exceeds"):
                    ci_shard.run_libtest(fake_bin, ["long_test_name"], Path(tmp), {})

    def test_run_shard_checks_source_state_and_runs_all_binaries_on_failure(self):
        with tempfile.TemporaryDirectory() as tmp:
            bundle = Path(tmp)
            bins = bundle / "bins"
            bins.mkdir()
            (bins / "bin_a").write_text("#!/bin/sh\nexit 101\n")
            (bins / "bin_b").write_text("#!/bin/sh\necho 'test result: ok. 1 passed; 0 failed; 0 ignored;'\n")
            manifest = {
                "config": "pq-keys",
                "source": {"sha": "abc", "inputs": "def"},
                "total_tests": 2,
                "binaries": [
                    {"binary": "bin_a", "target": "a", "manifest_dir": "zakura/pq-keys", "tests": ["t1"]},
                    {"binary": "bin_b", "target": "b", "manifest_dir": "zakura/pq-keys", "tests": ["t2"]},
                ],
            }
            (bundle / "manifest.json").write_text(json.dumps(manifest))

            with patch.object(dev, "source_state", return_value={"sha": "abc", "inputs": "other"}):
                self.assertEqual(ci_shard.run_shard(bundle, "1/1"), 3)

            ran: list[str] = []
            orig = ci_shard.run_libtest

            def spy(bin_path, names, cwd, env):
                ran.append(bin_path.name)
                return orig(bin_path, names, cwd, env)

            with patch.object(dev, "source_state", return_value={"sha": "abc", "inputs": "def"}), patch.object(
                ci_shard, "run_libtest", side_effect=spy
            ):
                self.assertEqual(ci_shard.run_shard(bundle, "1/1"), 101)
            self.assertEqual(ran, ["bin_a", "bin_b"])

    def test_reusable_shard_workflow_declares_required_env(self):
        # workflow_call does not inherit caller workflow-level env; missing these silently breaks cache pruning.
        wf = (REPO_ROOT / ".github/workflows/sharded-tests.yml").read_text()
        for key in ("WALLET_LIB_TARGET_DIR:", "CARGO_PROFILE_TEST_DEBUG:", "CARGO_PROFILE_DEV_DEBUG:"):
            self.assertIn(key, wf)


if __name__ == "__main__":
    unittest.main()
