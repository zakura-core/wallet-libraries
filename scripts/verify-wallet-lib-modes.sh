#!/usr/bin/env bash
set -euo pipefail

# Build the wallet-lib facade in every base/Orchard mode and prove each build
# reaches exactly one stack.
#
# The facade is the only crate here whose features are mutually exclusive, so it
# is excluded from the whole-workspace check and verified by this script
# instead. Both directions matter: a Zakura build that pulls a crates.io
# original, and an upstream build that pulls a `zakura-*` fork, are the same
# bug — two families of the same types in one binary — seen from either side.

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
manifest="$repo_root/manifests/sources.toml"

export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$repo_root/target/verify-wallet-lib-modes}"

probe_root="$(mktemp -d "${TMPDIR:-/tmp}/wallet-lib-modes.XXXXXX")"
trap 'rm -rf "$probe_root"' EXIT
export WALLET_LIB_PROBE_ROOT="$probe_root"
export WALLET_LIB_REPO_ROOT="$repo_root"
# Cargo applies `[patch.crates-io]` only from the root manifest, so each probe
# repeats the workspace's table to build against the same Common.
WALLET_LIB_PATCHES="$(python3 - "$repo_root/Cargo.toml" <<'PATCHES'
import json
import sys
import tomllib
from pathlib import Path

patches = tomllib.loads(Path(sys.argv[1]).read_text()).get("patch", {}).get("crates-io", {})
if patches:
    print("[patch.crates-io]")
    for name, source in patches.items():
        fields = ", ".join(f"{key} = {json.dumps(value)}" for key, value in source.items())
        print(f"{name} = {{ {fields} }}")
PATCHES
)"
export WALLET_LIB_PATCHES

# The facade's package name, read through the directory the manifest names.
facade="$(python3 - "$manifest" "$repo_root" <<'PY'
import sys
import tomllib
from pathlib import Path

manifest_path, repo_root = Path(sys.argv[1]), Path(sys.argv[2])

with manifest_path.open("rb") as manifest_file:
    directory = tomllib.load(manifest_file)["layout"]["facade"]

with (repo_root / directory / "Cargo.toml").open("rb") as facade_manifest:
    print(tomllib.load(facade_manifest)["package"]["name"])
PY
)"

# The crates.io originals of everything the Zakura stack forks, as a regex
# alternation anchored to the start of a `cargo tree --prefix none` line.
forbidden="$(python3 - "$manifest" <<'PY'
import sys
import tomllib

with open(sys.argv[1], "rb") as manifest_file:
    names = tomllib.load(manifest_file)["graph"]["forbidden"]

print("^(" + "|".join(names) + ") v")
PY
)"

check_mode() {
  local feature="$1"
  local pattern="$2"
  local description="$3"

  echo "== $facade with --features $feature"
  cargo check --manifest-path "$repo_root/Cargo.toml" \
    --package "$facade" --no-default-features --features "$feature" --locked

  # The facade is the root of its own tree, and its name starts with the same
  # prefix the upstream check looks for, so drop it before matching.
  local tree
  tree="$(cargo tree --manifest-path "$repo_root/Cargo.toml" \
    --package "$facade" --no-default-features --features "$feature" \
    --edges normal,build --prefix none --locked | grep -v "^$facade v")"

  if grep -Eq "$pattern" <<<"$tree"; then
    echo >&2
    echo "$description" >&2
    grep -E "$pattern" <<<"$tree" | sort -u | sed 's/^/  /' >&2
    return 1
  fi
}

echo "== $facade with default features"
cargo check --manifest-path "$repo_root/Cargo.toml" \
  --package "$facade" --locked

default_tree="$(cargo tree --manifest-path "$repo_root/Cargo.toml" \
  --package "$facade" --edges normal,build --prefix none --locked \
  | grep -v "^$facade v")"

if grep -Eq "$forbidden" <<<"$default_tree"; then
  echo >&2
  echo "a crates.io original entered the default Zakura build:" >&2
  grep -E "$forbidden" <<<"$default_tree" | sort -u | sed 's/^/  /' >&2
  exit 1
fi

check_mode lrz "^(zakura|zcashlabs)-" \
  "a fork entered the upstream build:"

check_mode zakura "$forbidden" \
  "a crates.io original entered the Zakura build:"

# `cargo tree` reports the active build graph, but Cargo #10801 can retain
# disabled weak dependencies in a downstream lockfile and metadata. Exercise
# the facade from outside this workspace in the two real consumer shapes.
python3 <<'PY'
import os
from pathlib import Path

probe_root = Path(os.environ["WALLET_LIB_PROBE_ROOT"])
wallet_lib = Path(os.environ["WALLET_LIB_REPO_ROOT"]) / "wallet-lib"
dependencies = {
    "lrz": (
        f'zakura-wallet-lib = {{ path = "{wallet_lib}", '
        'default-features = false, features = ["lrz"] }'
    ),
    "zakura": (
        f'zakura-wallet-lib = {{ path = "{wallet_lib}", '
        'default-features = false, features = ["zakura"] }'
    ),
    "zakura-default": f'zakura-wallet-lib = {{ path = "{wallet_lib}" }}',
}

for name, dependency in dependencies.items():
    consumer = probe_root / name
    (consumer / "src").mkdir(parents=True)
    (consumer / "Cargo.toml").write_text(
        f"""\
[package]
name = "{name}-wallet-lib-probe"
version = "0.0.0"
edition = "2021"

[dependencies]
{dependency}

{os.environ["WALLET_LIB_PATCHES"]}
"""
    )
    (consumer / "src" / "main.rs").write_text(
        'fn main() { println!("{}", zakura_wallet_lib::BACKEND); }\n'
    )
PY

for consumer in lrz zakura zakura-default; do
  cargo metadata --manifest-path "$probe_root/$consumer/Cargo.toml" \
    --format-version 1 > "$probe_root/$consumer/metadata.json"
done

python3 - "$probe_root" "$manifest" <<'PY'
import json
import re
import sys
import tomllib
from pathlib import Path

probe_root, source_manifest = Path(sys.argv[1]), Path(sys.argv[2])
with source_manifest.open("rb") as manifest_file:
    upstream_names = set(tomllib.load(manifest_file)["graph"]["forbidden"])

for consumer in ("lrz", "zakura", "zakura-default"):
    root = probe_root / consumer
    metadata = json.loads((root / "metadata.json").read_text())
    packages_by_id = {
        package["id"]: package["name"] for package in metadata["packages"]
    }
    package_names = set(packages_by_id.values())
    resolved_names = {
        packages_by_id[node["id"]] for node in metadata["resolve"]["nodes"]
    }
    # Patches the probe leaves unused are listed after the resolved packages.
    resolved_lock = (root / "Cargo.lock").read_text().partition("[[patch.unused]]")[0]
    lock_names = set(re.findall(r'^name = "([^"]+)"$', resolved_lock, re.MULTILINE))

    if consumer == "lrz":
        allowed = {"zakura-wallet-lib"}
        checks = {
            "metadata packages": {
                name for name in package_names if name.startswith("zakura-")
            } - allowed,
            "resolved nodes": {
                name for name in resolved_names if name.startswith("zakura-")
            } - allowed,
            "lockfile": {
                name for name in lock_names if name.startswith("zakura-")
            } - allowed,
        }
    else:
        checks = {
            "metadata packages": package_names & upstream_names,
            "resolved nodes": resolved_names & upstream_names,
            "lockfile": lock_names & upstream_names,
        }

    failures = {label: names for label, names in checks.items() if names}
    if consumer == "zakura":
        drifted_1_2 = {
            f'{package["name"]} {package["version"]}'
            for package in metadata["packages"]
            if package["name"].startswith("zakura-")
            and package["version"].startswith("1.2.0")
            and package["version"] != "1.2.0"
        }
        if drifted_1_2:
            failures["non-stable Zakura 1.2 packages"] = drifted_1_2

    if failures:
        for label, names in failures.items():
            print(
                f"{consumer} {label} contains the other backend: "
                + " ".join(sorted(names)),
                file=sys.stderr,
            )
        raise SystemExit(1)

print(
    "verified: external LRZ metadata/lock contains no Zakura forks, "
    "and external Zakura metadata/lock contains no LRZ originals"
)
PY

[[ "$(cargo run --quiet --manifest-path "$probe_root/lrz/Cargo.toml")" == "lrz" ]]
[[ "$(cargo run --quiet --manifest-path "$probe_root/zakura/Cargo.toml")" == "zakura" ]]
[[ "$(cargo run --quiet --manifest-path "$probe_root/zakura-default/Cargo.toml")" == "zakura" ]]

# Neither backend selected must fail loudly rather than build an empty facade.
if cargo check --manifest-path "$repo_root/Cargo.toml" \
  --package "$facade" --no-default-features --locked 2>/dev/null; then
  echo "selecting no backend must not compile" >&2
  exit 1
fi

# Both backends at once is what an LRZ consumer that forgot `default-features =
# false` produces; it must fail rather than resolve two stacks.
if cargo check --manifest-path "$repo_root/Cargo.toml" \
  --package "$facade" --features lrz,zakura --locked 2>/dev/null; then
  echo "selecting both backends must not compile" >&2
  exit 1
fi

# Resolve the facade as a fresh external consumer. The workspace lockfile
# cannot protect downstream users. Check that compatible Common requirements
# resolve without duplicate package identities and still build on the promised MSRV.
consumer="$(mktemp -d "${TMPDIR:-/tmp}/zakura-wallet-lib-consumer.XXXXXX")"
trap 'rm -rf "$probe_root" "$consumer"' EXIT
mkdir -p "$consumer/src"
cat > "$consumer/Cargo.toml" <<EOF
[package]
name = "external-wallet-lib-consumer"
version = "0.0.0"
edition = "2024"
rust-version = "1.97"

[dependencies]
zakura-wallet-lib = { path = "$repo_root/wallet-lib" }

$WALLET_LIB_PATCHES
EOF
cat > "$consumer/src/lib.rs" <<'EOF'
pub use zakura_wallet_lib::*;
EOF

echo "== fresh external consumer with Rust 1.97"
if ! rustup run 1.97 rustc --version >/dev/null 2>&1; then
  rustup toolchain install 1.97 --profile minimal --no-self-update
fi
cargo +1.97 generate-lockfile --manifest-path "$consumer/Cargo.toml"
cargo +1.97 metadata --manifest-path "$consumer/Cargo.toml" \
  --format-version 1 --locked > "$consumer/metadata.json"

python3 - "$consumer/metadata.json" "$repo_root/Cargo.toml" <<'PY'
import json
import sys
import tomllib
from pathlib import Path

packages = json.loads(Path(sys.argv[1]).read_text())["packages"]
patches = tomllib.loads(Path(sys.argv[2]).read_text()).get("patch", {}).get("crates-io", {})
expected = {
    "zakura-proofs",
    "zakura-zip321",
    "zakura-equihash",
    "zakura-transparent",
    "zakura-protocol",
    "zakura-address",
    "zakura-bellman",
    "zakura-bls12-381",
    "zakura-halo2-gadgets",
    "zakura-halo2-poseidon",
    "zakura-halo2-proofs",
    "zakura-jubjub",
    "zakura-keys",
    "zakura-orchard",
    "zakura-orchard-legacy",
    "zakura-note-encryption",
    "zakura-pairing",
    "zakura-pasta-curves",
    "zakura-primitives",
    "zakura-reddsa",
    "zakura-redjubjub",
    "zakura-sapling-crypto",
    "zakura-sinsemilla",
}
# Cargo checks the declared version ranges; inspect package identities here.
# A package the workspace pins to a Common commit must come from that commit.
def required_source(name):
    pin = patches.get(name)
    if pin is None:
        return "registry+https://github.com/rust-lang/crates.io-index"
    return f"git+{pin['git']}?rev={pin['rev']}#{pin['rev']}"


problems = []
for name in sorted(expected):
    matches = [package for package in packages if package["name"] == name]
    if (
        len(matches) != 1
        or matches[0]["source"] != required_source(name)
    ):
        problems.append(
            f"{name}: expected exactly one compatible package from {required_source(name)}, "
            f"found {matches or 'missing'}"
        )
if problems:
    print("fresh consumer did not resolve one compatible Common family:", file=sys.stderr)
    for problem in problems:
        print(f"  {problem}", file=sys.stderr)
    raise SystemExit(1)
PY

cargo +1.97 check --manifest-path "$consumer/Cargo.toml" --locked

echo "verified: Zakura is the clean default, each explicit backend resolves"
echo "to exactly one stack, a fresh Rust 1.97 consumer resolves compatible Common packages, and"
echo "neither no-backend nor both-backends compiles"
