#!/usr/bin/env python3
"""Focused wallet checks with reusable, exclusively owned Cargo build directories."""
from __future__ import annotations

import argparse
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[1]
CONFIGS = {
    # Wallet defaults exclude application adapters and the mutually exclusive facade.
    "default": (["--workspace", "--exclude", "zakura-wallet-lib", "--exclude", "zakura-pir-client", "--exclude", "zakura-one-time-ivk-scenarios"], []),
    "zewif": (["-p", "zakura-client-sqlite"], ["zewif", "test-dependencies"]),
    "sync": (["-p", "zakura-client-backend", "-p", "zakura-client-sqlite"], ["orchard", "test-dependencies", "zakura-client-backend/sync"]),
    "tor": (["-p", "zakura-client-backend"], ["tor", "lightwalletd-tonic-tls-webpki-roots", "test-dependencies"]),
    "tor-client": (["-p", "zakura-client-backend"], ["tor-client", "lightwalletd-tonic-tls-webpki-roots", "test-dependencies"]),
    "orchard": (["-p", "zakura-client-backend", "-p", "zakura-client-sqlite"], ["orchard", "test-dependencies"]),
    "transparent": (["-p", "zakura-client-backend", "-p", "zakura-client-sqlite"], ["orchard", "transparent-inputs", "test-dependencies", "unstable"]),
    "pczt-wallet": (["-p", "zakura-client-backend", "-p", "zakura-client-sqlite"], ["orchard", "transparent-inputs", "test-dependencies", "unstable", "zakura-client-sqlite/pczt-tests"]),
    "transparent-import": (["-p", "zakura-client-backend", "-p", "zakura-client-sqlite"], ["orchard", "transparent-inputs", "transparent-key-import", "test-dependencies", "unstable"]),
    "proving": (["-p", "zakura-client-backend", "-p", "zakura-client-sqlite"], ["orchard", "transparent-inputs", "transparent-key-import", "test-dependencies", "pczt-tests", "proving-tests", "unstable"]),
    "pczt": (["-p", "zakura-pczt"], ["internal-tests"]),
    "sqlite": (["-p", "zakura-client-sqlite"], ["test-dependencies"]),
    # Product lanes retain their existing behavior and select the consolidated client.
    "enhance-wallet": (["-p", "zakura-pir-client"], ["enhance", "wallet"]),
    "enhance": (["-p", "zakura-pir-client"], ["enhance"]),
    "enhance-testing": (["-p", "zakura-pir-client"], ["enhance", "testing"]),
    # Engine, standalone recovery and wallet settlement are independent capabilities.
    "transparent-engine": (["-p", "zakura-pir-client"], ["transparent"]),
    "transparent-engine-store": (["-p", "zakura-pir-client"], ["transparent", "engine-store", "engine-conformance", "reqwest"]),
    "transparent-filter-client": (["-p", "zakura-pir-client"], ["transparent", "reqwest"]),
    "transparent-pir": (["-p", "zakura-pir-client"], ["transparent", "transparent-wallet"]),
    "transparent-recovery-types": (["-p", "zakura-pir-protocol"], ["transparent-inputs"]),
    "transparent-recovery": (["-p", "zakura-pir-client"], ["transparent", "recovery"]),
    "transparent-pir-sqlite": (["-p", "zakura-pir-client"], ["transparent", "sqlite"]),
    "transparent-pir-testing": (["-p", "zakura-pir-client"], ["transparent", "sqlite", "testing", "engine-conformance", "reqwest"]),
    "receiver-wallet": (["-p", "zakura-pir-client"], ["receiver-wallet"]),
    "pq-shielded-transactions": (["-p", "zakura-client-backend"], ["pq-shielded-transactions"]),
    "hybrid-sync": (["-p", "zakura-client-backend"], ["hybrid-kem", "sync", "test-dependencies"]),
    "hybrid-kem": (["-p", "zakura-client-backend"], ["hybrid-kem"]),
    "pq-shielded-regtest": (["-p", "zakura-pir-client"], ["pq-shielded-regtest"]),
    # The wallet step of recovery witnesses; its tests use a SQLite wallet and in-process queries.
    "recovery-witness-wallet": (["-p", "zakura-pir-client"], ["recovery-witness-wallet"]),
    # Hybrid payments by tag over PIR. The payment suite of `pq-shielded-regtest` tests it.
    "discovery": (["-p", "zakura-pir-client"], ["discovery"]),
    # Public lightwalletd transport remains explicitly selected.
    "transaction-status-core": (["-p", "zakura-pir-client"], ["status"]),
    "transaction-status-lightwalletd": (["-p", "zakura-pir-client"], ["status", "lightwalletd"]),
    "receiver-protocol": (["-p", "zakura-pir-protocol"], ["receiver"]),
    "recovery-witness-protocol": (["-p", "zakura-pir-protocol"], ["recovery-witness"]),
    "one-time-ivk-scenarios": (["-p", "zakura-one-time-ivk-scenarios"], []),
    # Unpublished borrowed transaction reader; its typed oracles are dev-only.
    "transaction-wire": (["-p", "zakura-transaction-wire"], []),
    # Transport-free service config resolution, consumed from git by zcash_voting.
    "service-config": (["-p", "zakura-service-config"], []),
    # Wallet PIR config profile and its validation CLI.
    "pir-config": (["-p", "zakura-pir-config"], []),
    # Encoding-independent PQ key derivation, signer interface and pool.
    "pq-keys": (["-p", "zakura-pq-keys"], ["test-dependencies"]),
    # Library that rebuilds note paths of the rehashed trees.
    "recovery-tree": (["-p", "zakura-recovery-tree"], []),
    # Downloads and storage for those paths in the wallet crates.
    "recovery-trees": (["-p", "zakura-client-backend", "-p", "zakura-client-sqlite"], ["orchard", "transparent-inputs", "recovery-trees", "test-dependencies", "unstable"]),
    # Unpublished single-key PQ transparent payments on Regtest.
    "pq-transparent-regtest": (["-p", "zakura-pczt", "-p", "zakura-client-backend", "-p", "zakura-client-sqlite"], ["zakura-client-sqlite/orchard", "zakura-client-backend/lightwalletd-tonic-transport"]),
    # Role lanes cover formats and server-only helpers independently.
    "pir-protocol": (["-p", "zakura-pir-protocol"], ["enhance", "status", "transparent-inputs", "receiver-crypto", "recovery-witness", "discovery", "native", "http-endpoint"]),
    "pir-server": (["-p", "zakura-pir-server-core", "-p", "zakura-pir-publisher", "-p", "zakura-pir-query-server"], ["enhance", "status", "transparent", "receiver", "receiver-crypto", "recovery-witness"]),
    "pir-client": (["-p", "zakura-pir-client"], ["enhance", "status", "transparent", "receiver", "recovery-witness", "native"]),
    # Final local feature-interaction coverage; independent CI lanes remain authoritative.
    "pir-integration": (["-p", "zakura-pir-protocol", "-p", "zakura-pir-server-core", "-p", "zakura-pir-publisher", "-p", "zakura-pir-query-server", "-p", "zakura-pir-client"], ["enhance", "status", "transparent", "transparent-inputs", "receiver-wallet", "receiver-crypto", "recovery-witness", "recovery-witness-wallet", "discovery", "native", "http-endpoint", "sqlite", "testing", "engine-conformance", "reqwest", "lightwalletd", "cli"]),
}

VERIFY = ("dependency-boundary", "zakura-graph", "wallet-lib-modes", "vendor-ancestry", "dependency-graph")


def capture(argv: list[str], **kwargs) -> str:
    return subprocess.check_output(argv, cwd=ROOT, text=True, **kwargs).strip()


def source_state() -> dict[str, str]:
    """Attribute results to HEAD and the actual tracked/untracked source inputs."""
    digest = hashlib.sha256()
    names = subprocess.check_output(["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard"], cwd=ROOT).split(b"\0")
    for name in sorted(set(names) - {b""}):
        path = ROOT / os.fsdecode(name)
        # Editor preferences and output files do not affect validation inputs.
        if path.parts[len(ROOT.parts)] in {".vscode", "target"}:
            continue
        digest.update(name + b"\0")
        digest.update(path.read_bytes() if path.is_file() else b"<missing>")
    return {"sha": capture(["git", "rev-parse", "HEAD"]), "inputs": digest.hexdigest()}


def build_identity(config: str, profile: str) -> str:
    rust = capture(["rustc", "-vV"])
    host = re.search(r"^host: (.+)$", rust, re.M).group(1)
    target = os.environ.get("CARGO_BUILD_TARGET", host)
    # Custom JSON targets can be absolute paths. Keep cache paths below the
    # configured root, and distinguish targets with identical file names.
    target_name = re.sub(r"[^A-Za-z0-9_.-]", "_", Path(target).name)
    if target_name in {"", ".", ".."}:
        target_name = "custom-target"
    target_contents = Path(target).read_bytes() if Path(target).is_file() else b""
    # Include flags that make artifacts incompatible. Revisions are provenance,
    # not cache keys: Cargo fingerprints decide what can be reused.
    flags = {k: os.environ.get(k, "") for k in ("RUSTFLAGS", "CARGO_ENCODED_RUSTFLAGS", "RUSTC_WRAPPER")}
    for k, v in os.environ.items():
        if v and (k.startswith("CARGO_TARGET_") and k.endswith(("_RUSTFLAGS", "_LINKER")) or k.startswith("CARGO_PROFILE_")):
            flags[k] = v
    custom_target = (target.encode() + target_contents) if target.endswith(".json") or Path(target).name != target else b""
    key = hashlib.sha256((rust + json.dumps(flags, sort_keys=True)).encode() + custom_target).hexdigest()[:12]
    return f"{target_name}/{key}/{config}/{profile}"


class Lease:
    """Nonblocking OS lease; killed owners release it without stale-PID recovery."""
    def __init__(self, root: Path, identity: str | None):
        self.exact = identity is None
        self.root = root if self.exact else root / identity
        self.lock = None
        self.path = None

    def _try_acquire(self, path: Path) -> bool:
        path.mkdir(parents=True, exist_ok=True)
        lock = (path / ".lease").open("a+")
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            lock.close()
            return False
        self.lock, self.path = lock, path
        (path / "owner.json").write_text(json.dumps({"pid": os.getpid(), "checkout": str(ROOT), "source": source_state()}, indent=2) + "\n")
        return True

    def __enter__(self):
        self.root.mkdir(parents=True, exist_ok=True)
        if self.exact:
            if self._try_acquire(self.root):
                return self
            raise RuntimeError(f"build directory is already leased: {self.root}")
        for slot in range(1024):
            if self._try_acquire(self.root / str(slot)):
                return self
        raise RuntimeError("all build directories are leased; finish an existing check")

    def __exit__(self, *exc):
        (self.path / "owner.json").unlink(missing_ok=True)
        self.lock.close()


def open_lease(config: str, profile: str) -> Lease:
    """Acquire an explicit flat target directory (for ephemeral CI runners) or a leased slot."""
    explicit = os.environ.get("WALLET_LIB_TARGET_DIR", "").strip()
    if explicit:
        return Lease(Path(explicit).expanduser().resolve(), None)
    root = Path(os.environ.get("WALLET_LIB_BUILD_ROOT", str(Path.home() / ".cache/wallet-libraries/targets"))).expanduser().resolve()
    return Lease(root, build_identity(config, profile))


def cargo_args(args) -> list[str]:
    packages, features = CONFIGS[args.config]
    if args.package:
        manifest = packages[:2] if packages[:1] == ["--manifest-path"] else []
        packages = manifest + [item for p in args.package for item in ("-p", p)]
        if "zakura-wallet-lib" in args.package:
            raise ValueError("the facade has exclusive backends; use verify --only wallet-lib-modes")
    return packages + (["--features", ",".join(features)] if features else [])


def run(argv: list[str], env: dict, *, output=False, pass_fds=()):
    print("+ " + " ".join(argv), flush=True)
    return subprocess.run(argv, cwd=ROOT, env=env, text=True, stdout=subprocess.PIPE if output else None, check=False, pass_fds=pass_fds)


def write_result(path: Path, result: dict):
    temporary = path.with_suffix(".tmp")
    temporary.write_text(json.dumps(result, indent=2) + "\n")
    temporary.replace(path)


def execute(args) -> int:
    root = Path(os.environ.get("WALLET_LIB_BUILD_ROOT", str(Path.home() / ".cache/wallet-libraries/targets"))).expanduser().resolve()
    explicit_target = os.environ.get("WALLET_LIB_TARGET_DIR", "").strip()
    profile = args.profile or ("test" if args.command in {"test", "verify"} else "dev")
    config = (args.only or "verify") if args.command == "verify" else args.config
    if args.command == "doctor":
        identity = build_identity(config, profile)
        print(capture(["rustc", "-vV"]))
        print(capture(["cargo", "--version"]))
        target_display = Path(explicit_target).expanduser().resolve() if explicit_target else (root / identity)
        print(f"configuration: {args.config}; profile: {profile}; build root: {target_display}")
        packages, _ = CONFIGS[args.config]
        manifest = packages[:2] if packages[:1] == ["--manifest-path"] else []
        ready = subprocess.run(["cargo", "metadata", *manifest, "--locked", "--offline", "--format-version", "1"], cwd=ROOT, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
        print("dependencies: ready offline" if ready.returncode == 0 else "dependencies: not ready offline; run cargo fetch --locked")
        if explicit_target:
            owner = Path(explicit_target).expanduser().resolve() / "owner.json"
            if owner.is_file():
                print(f"build owner: {owner}: {owner.read_text().strip()}")
        else:
            for owner in sorted(root.glob("*/*/*/*/*/owner.json")):
                print(f"build owner: {owner}: {owner.read_text().strip()}")
        return ready.returncode
    if args.command == "verify" and not args.only and explicit_target:
        raise ValueError("WALLET_LIB_TARGET_DIR cannot be used with unfiltered verify; pass --only or use WALLET_LIB_BUILD_ROOT")
    with open_lease(config, profile) as lease:
        print(f"build directory: {lease.path}", flush=True)
        env = dict(os.environ, CARGO_TARGET_DIR=str(lease.path))
        if args.cases:
            env["PROPTEST_CASES"] = str(args.cases)
        before = source_state()
        started = time.monotonic()
        code = 1
        try:
            if args.command == "verify":
                groups = [args.only] if args.only else list(VERIFY)
                for group in groups:
                    code = run([str(ROOT / "scripts" / f"verify-{group}.sh")], env, pass_fds=(lease.lock.fileno(),)).returncode
                    if code:
                        break
                else:
                    code = 0
                if code == 0 and not args.only:
                    for name in CONFIGS:
                        nested = [sys.executable, str(Path(__file__).resolve()), "test", "--config", name]
                        code = run(nested, env, pass_fds=(lease.lock.fileno(),)).returncode
                        if code:
                            break
            else:
                command = "clippy" if args.command == "lint" else args.command
                argv = ["cargo", command, "--locked", "--profile", profile] + cargo_args(args)
                if args.command in {"check", "lint"}:
                    argv.append("--all-targets")
                if args.command == "lint":
                    argv.append("--no-deps")
                if args.doc:
                    argv.append("--doc")
                if args.filter:
                    argv.append(args.filter)
                    flags = (["--exact"] if args.exact else []) + (["--ignored"] if args.ignored else [])
                    harness = ["--", "--list"] + flags
                    listing = run(argv + harness, env, output=True, pass_fds=(lease.lock.fileno(),))
                    print(listing.stdout, end="")
                    if listing.returncode:
                        code = listing.returncode
                    elif not any(line.endswith(": test") for line in listing.stdout.splitlines()):
                        print(f"no tests selected by {args.filter!r}", file=sys.stderr)
                        code = 2
                    else:
                        if flags:
                            # Ignored tests here are timing experiments that report by printing.
                            argv += ["--"] + flags + (["--nocapture"] if args.ignored else [])
                        code = run(argv, env, pass_fds=(lease.lock.fileno(),)).returncode
                else:
                    code = run(argv, env, pass_fds=(lease.lock.fileno(),)).returncode
        finally:
            after = source_state()
            if before != after:
                code = 3
                print("source inputs changed during validation; result invalidated", file=sys.stderr)
            result = {"source": before, "source_after": after, "config": config, "profile": profile, "pid": os.getpid(), "checkout": str(ROOT), "duration_seconds": time.monotonic() - started, "exit_code": code, "status": "pass" if code == 0 else "invalidated" if before != after else "fail"}
            write_result(lease.path / "last-result.json", result)
            print(f"result: {lease.path / 'last-result.json'}", flush=True)
        return code


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("doctor", "check", "test", "lint", "verify"))
    parser.add_argument("filter", nargs="?", help="test-name substring")
    parser.add_argument("--config", choices=CONFIGS, default="default")
    parser.add_argument("-p", "--package", action="append")
    parser.add_argument("--profile", help="Cargo profile; final validation uses test")
    parser.add_argument("--exact", action="store_true")
    parser.add_argument("--ignored", action="store_true", help="run only ignored tests, showing their output")
    parser.add_argument("--cases", type=int, help="how many random cases each property test tries, unless it fixes its own count")
    parser.add_argument("--doc", action="store_true", help="run only documentation tests")
    parser.add_argument("--only", choices=VERIFY, help="one repository verification script")
    # Options may follow the command or the test filter, as documented.
    args = parser.parse_intermixed_args(argv)
    if args.profile and not re.fullmatch(r"[A-Za-z0-9_-]+", args.profile):
        parser.error("profile names must contain only letters, digits, underscores, or hyphens")
    if (args.filter or args.exact or args.doc) and args.command != "test":
        parser.error("test filters require the test command")
    if args.exact and not args.filter:
        parser.error("--exact requires a test-name filter")
    if args.ignored and not args.filter:
        parser.error("--ignored requires a test-name filter")
    if args.doc and args.ignored:
        parser.error("--doc cannot be combined with --ignored")
    if args.cases is not None and (args.command != "test" or args.cases < 1):
        parser.error("--cases requires the test command and a positive number")
    if args.only and args.command != "verify":
        parser.error("--only requires verify")
    if args.package and args.command in {"doctor", "verify"}:
        parser.error("package filters require check, test, or lint")
    try:
        return execute(args)
    except (ValueError, RuntimeError, subprocess.CalledProcessError, OSError) as error:
        print(f"development check failed: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
