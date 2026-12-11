#!/usr/bin/env python3
"""Build test binaries once and run deterministic libtest shards across CI runners."""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys

import dev

MAX_ARGV_BYTES = 256 * 1024
TEST_RESULT_RE = re.compile(
    r"test result:\s+\S+\.\s+(\d+)\s+passed;\s+(\d+)\s+failed;\s+(\d+)\s+ignored;"
)


def parse_terse_test_list(output: str) -> list[str]:
    """Extract test names from `libtest --list --format terse` output."""
    return sorted(line[: -len(": test")] for line in output.splitlines() if line.endswith(": test"))


def parse_libtest_counts(output: str) -> tuple[int, int, int] | None:
    """Parse (passed, failed, ignored) from libtest output, or None if missing."""
    matches = TEST_RESULT_RE.findall(output)
    if not matches:
        return None
    passed, failed, ignored = matches[-1]
    return int(passed), int(failed), int(ignored)


def parse_shard_spec(spec: str) -> tuple[int, int]:
    """Parse a 1-indexed shard spec like '1/4' into (index, total)."""
    parts = spec.split("/")
    if len(parts) != 2 or not parts[0].isdigit() or not parts[1].isdigit():
        raise ValueError(f"invalid shard spec {spec!r}; expected INDEX/TOTAL (e.g. 1/4)")
    index, total = int(parts[0]), int(parts[1])
    if total < 1 or index < 1 or index > total:
        raise ValueError(f"shard index out of range in {spec!r}; require 1 <= INDEX <= TOTAL")
    return index, total


def select_shard_tests(binaries: list[dict], index: int, total: int) -> list[tuple[dict, list[str]]]:
    """Deterministically partition tests across shards using sorted round-robin stride.

    Sorting by (binary, test_name) places tests from the same crate and module adjacently, so
    taking every `total`-th item balances slow modules evenly across shards while keeping each
    binary's assigned tests in one libtest process (preserving process-local proving-key caches).
    """
    ordered = sorted(
        (entry["binary"], test_name, bin_idx)
        for bin_idx, entry in enumerate(binaries)
        for test_name in entry["tests"]
    )
    by_binary: dict[int, list[str]] = {}
    for _, test_name, bin_idx in ordered[index - 1 :: total]:
        by_binary.setdefault(bin_idx, []).append(test_name)
    return [(binaries[bin_idx], names) for bin_idx, names in sorted(by_binary.items())]


def extract_test_artifacts(json_lines: str, repo_root: Path) -> list[dict]:
    """Collect compiled test executables from `cargo test --no-run --message-format=json`."""
    artifacts: list[dict] = []
    seen: set[str] = set()
    for line in json_lines.splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            continue
        if msg.get("reason") != "compiler-artifact" or not msg.get("profile", {}).get("test", False):
            continue
        executable = msg.get("executable")
        if not executable or executable in seen:
            continue
        seen.add(executable)
        manifest_dir = os.path.relpath(Path(msg["manifest_path"]).resolve().parent, repo_root.resolve())
        artifacts.append(
            {
                "executable": executable,
                "target": msg.get("target", {}).get("name", ""),
                "manifest_dir": manifest_dir,
            }
        )
    return artifacts


def run_libtest(bin_path: Path, names: list[str], cwd: Path, env: dict[str, str]) -> int:
    """Run one libtest process, streaming output and verifying executed test counts."""
    argv_bytes = sum(len(name.encode("utf-8")) + 1 for name in names)
    if argv_bytes > MAX_ARGV_BYTES:
        raise ValueError(f"{bin_path.name} shard argv ({argv_bytes} bytes) exceeds {MAX_ARGV_BYTES}; increase shard count")

    captured: list[str] = []
    with subprocess.Popen(
        [str(bin_path), "--exact", *names],
        cwd=cwd,
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    ) as proc:
        assert proc.stdout is not None
        for line in proc.stdout:
            sys.stdout.write(line)
            sys.stdout.flush()
            captured.append(line)
        returncode = proc.wait()
    if returncode != 0:
        return returncode

    counts = parse_libtest_counts("".join(captured))
    if counts is None:
        print(f"missing libtest summary line for {bin_path.name} (expected {len(names)} tests)", file=sys.stderr)
        return 2
    executed = sum(counts)
    if executed != len(names):
        print(
            f"test count mismatch for {bin_path.name}: assigned {len(names)}, "
            f"libtest reported {executed} ({counts[0]} passed, {counts[1]} failed, {counts[2]} ignored)",
            file=sys.stderr,
        )
        return 2
    return 0


def build_bundle(config: str, out_dir: Path) -> int:
    """Compile a dev.py configuration once, run its doctests, and bundle non-empty test binaries."""
    out_dir = out_dir.resolve()
    bins_dir = out_dir / "bins"
    bins_dir.mkdir(parents=True, exist_ok=True)

    cargo_tail = dev.cargo_args(argparse.Namespace(config=config, package=None))
    with dev.open_lease(config, "test") as lease:
        print(f"build directory: {lease.path}", flush=True)
        env = dict(os.environ, CARGO_TARGET_DIR=str(lease.path))
        before = dev.source_state()

        compile_argv = [
            "cargo",
            "test",
            "--locked",
            "--profile",
            "test",
            "--no-run",
            "--message-format=json-render-diagnostics",
            *cargo_tail,
        ]
        print("+ " + " ".join(compile_argv), flush=True)
        proc = subprocess.run(
            compile_argv,
            cwd=dev.ROOT,
            env=env,
            stdout=subprocess.PIPE,
            stderr=None,
            text=True,
            pass_fds=(lease.lock.fileno(),),
        )
        if proc.returncode != 0:
            return proc.returncode

        manifest_binaries: list[dict] = []
        total_tests = 0
        for artifact in extract_test_artifacts(proc.stdout, dev.ROOT):
            exe_path = Path(artifact["executable"])
            pkg_dir = (dev.ROOT / artifact["manifest_dir"]).resolve()
            listing = subprocess.run(
                [str(exe_path), "--list", "--format", "terse"],
                cwd=pkg_dir,
                env=dict(env, CARGO_MANIFEST_DIR=str(pkg_dir)),
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            if listing.returncode != 0:
                print(listing.stderr, file=sys.stderr)
                return listing.returncode
            tests = parse_terse_test_list(listing.stdout)
            if not tests:
                continue

            shutil.copy2(exe_path, bins_dir / exe_path.name)
            total_tests += len(tests)
            manifest_binaries.append(
                {
                    "binary": exe_path.name,
                    "target": artifact["target"],
                    "manifest_dir": artifact["manifest_dir"],
                    "tests": tests,
                }
            )

        if total_tests == 0:
            print(f"no tests discovered for config {config!r}", file=sys.stderr)
            return 2

        doc_code = dev.run(
            ["cargo", "test", "--locked", "--profile", "test", "--doc", *cargo_tail],
            env,
            pass_fds=(lease.lock.fileno(),),
        ).returncode
        if doc_code != 0:
            return doc_code

        if before != dev.source_state():
            print("source inputs changed during validation; result invalidated", file=sys.stderr)
            return 3

    manifest = {
        "config": config,
        "source": before,
        "total_tests": total_tests,
        "binaries": manifest_binaries,
    }
    (out_dir / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
    print(f"bundled {len(manifest_binaries)} test binaries ({total_tests} tests) into {out_dir}", flush=True)
    return 0


def run_shard(bundle_dir: Path, shard_spec: str) -> int:
    """Execute one deterministic shard from a pre-built test bundle."""
    index, total = parse_shard_spec(shard_spec)
    bundle_dir = bundle_dir.resolve()
    manifest = json.loads((bundle_dir / "manifest.json").read_text())

    if manifest.get("source") is not None and dev.source_state() != manifest["source"]:
        print("bundle source mismatch with current checkout", file=sys.stderr)
        return 3

    assignments = select_shard_tests(manifest["binaries"], index, total)
    assigned_count = sum(len(names) for _, names in assignments)
    print(
        f"shard {index}/{total} for {manifest['config']}: "
        f"{assigned_count} of {manifest['total_tests']} tests across {len(assignments)} binaries",
        flush=True,
    )

    first_failure = 0
    for entry, names in assignments:
        bin_path = bundle_dir / "bins" / entry["binary"]
        os.chmod(bin_path, 0o755)
        pkg_dir = (dev.ROOT / entry["manifest_dir"]).resolve()
        print(f"== Running {entry['target']} ({entry['binary']}, {len(names)} tests) ==", flush=True)
        code = run_libtest(bin_path, names, pkg_dir, dict(os.environ, CARGO_MANIFEST_DIR=str(pkg_dir)))
        if code != 0 and first_failure == 0:
            first_failure = code
    return first_failure


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    b = sub.add_parser("build", help="build test binaries once, run doctests, and write a bundle")
    b.add_argument("--config", choices=dev.CONFIGS, required=True)
    b.add_argument("--out", type=Path, required=True)

    r = sub.add_parser("run", help="run one deterministic shard from a bundle")
    r.add_argument("--bundle", type=Path, required=True)
    r.add_argument("--shard", required=True, help="1-indexed shard spec, e.g. 1/4")

    args = parser.parse_args(argv)
    try:
        if args.command == "build":
            return build_bundle(args.config, args.out)
        return run_shard(args.bundle, args.shard)
    except (ValueError, RuntimeError, subprocess.CalledProcessError, OSError) as error:
        print(f"ci shard failed: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
