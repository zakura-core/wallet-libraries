#!/usr/bin/env python3
"""Publish the wallet release in dependency order; dry-run unless --publish is given."""
import argparse
import io
import json
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import time
import tomllib
import urllib.error
import urllib.request

ROOT = Path(__file__).resolve().parents[1]
# Share the graph check's repository predicate, also when loaded from another directory.
sys.path.insert(0, str(ROOT / "scripts"))
import dependency_boundary  # noqa: E402
# Include optional and development dependencies in the order, since Cargo
# resolves them when it prepares the package for the registry.
ORDER = (
    "zakura/service-config",
    "zakura/filters",
    "zakura/pir-protocol",
    "zakura/pir-config",
    "zakura/pir-server-core",
    "zakura/pir-publisher",
    "zakura/pir-query-server",
    "zakura/one-time-ivk",
    "zakura/near-intents",
    "zakura/pq-keys",
    "zakura/recovery-tree",
    "librustzcash/pczt",
    "librustzcash/zcash_client_backend",
    "librustzcash/zcash_client_sqlite",
    "wallet-lib",
    "zakura/pir-client",
)


class ReleaseError(Exception):
    pass


def git(root, *args):
    return subprocess.check_output(["git", *args], cwd=root, text=True).strip()


def check_checkout(root, head):
    if git(root, "rev-parse", "HEAD") != head:
        raise ReleaseError("The checkout changed during publishing. Stop and use the original release commit.")
    if git(root, "status", "--porcelain", "--untracked-files=normal"):
        raise ReleaseError("Use a clean checkout with all release changes committed.")


def dependency_tables(manifest):
    for section in (manifest, *manifest.get("target", {}).values()):
        for key in ("dependencies", "dev-dependencies", "build-dependencies"):
            yield section.get(key, {})


def forbidden_dependency(root, name, dep):
    """Reuse the wallet graph policy before resolving or packaging any release."""
    policy = tomllib.loads((root / "manifests/sources.toml").read_text())["dependency_boundary"]
    return dependency_boundary.dependency_reason(name, dep.get("git"),
        set(policy["wallet_pir_packages"]), set(policy["node_packages"]))


def ordered_packages(root):
    """Validate local dependency order even during development on unpublished Git sources."""
    workspace = tomllib.loads((root / "Cargo.toml").read_text())["workspace"]
    packages = []
    for directory in ORDER:
        path = root / directory / "Cargo.toml"
        manifest = tomllib.loads(path.read_text())
        package = manifest["package"]
        if package.get("publish") is False:
            raise ReleaseError(f"{package['name']} disables publication.")
        packages.append({"name": package["name"], "version": package["version"],
                         "path": path, "manifest": manifest})
    names = {p["name"]: p for p in packages}
    seen = set()
    upstream = set()
    for package in packages:
        for table in dependency_tables(package["manifest"]):
            for alias, dep in table.items():
                if isinstance(dep, str):
                    dep = {"version": dep}
                if dep.get("workspace"):
                    dep = workspace["dependencies"][alias]
                    if isinstance(dep, str):
                        dep = {"version": dep}
                name = dep.get("package", alias)
                reason = forbidden_dependency(root, name, dep)
                if reason:
                    raise ReleaseError(f"{package['name']} depends on the {reason}.")
                if name in names:
                    version = names[name]["version"]
                    if dep.get("version", "").removeprefix("=") != version:
                        raise ReleaseError(f"{package['name']} has a mismatched dependency on {name}.")
                    if name not in seen:
                        raise ReleaseError(f"{name} must be published before {package['name']}.")
                elif "git" in dep:
                    upstream.add((name, dep.get("version", "")))
        seen.add(package["name"])
    return packages, sorted(upstream)


def release_packages(root):
    packages, upstream = ordered_packages(root)
    for name, requirement in upstream:
        if not requirement.startswith("="):
            raise ReleaseError(f"{name} needs an exact registry version before publishing.")
    return packages, [(name, requirement[1:]) for name, requirement in upstream]


def registry_version(name, version):
    """Return absent/available/yanked; network errors must not mean absent."""
    request = urllib.request.Request(
        f"https://crates.io/api/v1/crates/{name}/{version}",
        headers={"User-Agent": "wallet-libraries-release-script"},
    )
    try:
        with urllib.request.urlopen(request, timeout=20) as response:
            data = json.load(response)["version"]
    except urllib.error.HTTPError as error:
        if error.code == 404:
            return "absent"
        raise ReleaseError(f"Cannot check {name} {version}: registry HTTP {error.code}.") from None
    except (urllib.error.URLError, TimeoutError, ValueError, KeyError) as error:
        raise ReleaseError(f"Cannot check {name} {version}: {type(error).__name__}.") from None
    return "yanked" if data["yanked"] else "available"


def wait_for_publication(name, version):
    deadline = time.monotonic() + 120
    while True:
        status = registry_version(name, version)
        if status == "available":
            return
        if status == "yanked" or time.monotonic() >= deadline:
            raise ReleaseError(f"Confirm {name} {version} on crates.io before rerunning the script.")
        time.sleep(5)


# Cargo regenerates these on every packaging run. Cargo.toml is also generated,
# but it alone shows settings inherited from the workspace, so it is compared
# through `manifest_contract`.
GENERATED_PACKAGE_FILES = frozenset({"Cargo.lock", ".cargo_vcs_info.json"})
DEPENDENCY_KINDS = {"dependencies": "dependencies", "dev-dependencies": "dev-dependencies",
                    "dev_dependencies": "dev-dependencies", "build-dependencies": "build-dependencies",
                    "build_dependencies": "build-dependencies"}


def manifest_contract(data, name, version):
    """Return the build-relevant parts of a normalized Cargo.toml.

    Cargo spells the rest of the file differently across versions, but these
    parts resolve workspace inheritance, which Cargo.toml.orig does not show:
    edition, rust-version, links, features and every dependency declaration.
    """
    try:
        manifest = tomllib.loads(data.decode())
    except (UnicodeDecodeError, tomllib.TOMLDecodeError):
        raise ReleaseError(f"Cannot parse the {name} {version} Cargo.toml.") from None
    package = manifest.get("package", {})
    contract = {"package": {key: package.get(key) for key in ("edition", "rust-version", "links")},
                "features": {key: sorted(value) for key, value in manifest.get("features", {}).items()}}
    sections = {"": manifest, **{f"target.{key}.": value for key, value in manifest.get("target", {}).items()}}
    for label, section in sections.items():
        for key, kind in DEPENDENCY_KINDS.items():
            for alias, dep in section.get(key, {}).items():
                dep = {"version": dep} if isinstance(dep, str) else dict(dep)
                if "default_features" in dep:
                    dep["default-features"] = dep.pop("default_features")
                if "features" in dep:
                    dep["features"] = sorted(dep["features"])
                contract[f"{label}{kind}.{alias}"] = dep
    return contract


def crate_files(data, name, version):
    """Map each archived path, minus its top directory, to its bytes, without extracting.

    Generated files are left out (see `GENERATED_PACKAGE_FILES`). Non-file
    entries map to their tar type, so they still compare by presence and kind.
    """
    prefix = f"{name}-{version}/"
    files = {}
    try:
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as archive:
            for member in archive:
                if not member.name.startswith(prefix):
                    raise ReleaseError(f"{name} {version} has an unexpected archive entry: {member.name}.")
                path = member.name.removeprefix(prefix)
                if path in GENERATED_PACKAGE_FILES or member.isdir():
                    continue
                files[path] = archive.extractfile(member).read() if member.isfile() else member.type
    except (tarfile.TarError, EOFError, OSError) as error:
        raise ReleaseError(f"Cannot read the {name} {version} archive: {type(error).__name__}.") from None
    return files


def registry_crate(name, version):
    """Download the published .crate archive for one version."""
    request = urllib.request.Request(
        f"https://static.crates.io/crates/{name}/{name}-{version}.crate",
        headers={"User-Agent": "wallet-libraries-release-script"},
    )
    try:
        with urllib.request.urlopen(request, timeout=60) as response:
            return response.read()
    except urllib.error.HTTPError as error:
        raise ReleaseError(f"Cannot download {name} {version}: registry HTTP {error.code}.") from None
    except (urllib.error.URLError, TimeoutError) as error:
        raise ReleaseError(f"Cannot download {name} {version}: {type(error).__name__}.") from None


def check_published_sources(root, target, packages, published):
    """Refuse a release whose already published versions differ from this checkout.

    Packages every selected crate without building (so local dependencies
    resolve through Cargo's overlay), then compares each name in `published`
    with its crates.io archive: the files byte for byte, and Cargo.toml through
    `manifest_contract`. A changed crate that keeps its version would
    otherwise pass verification against local sources and break on crates.io.
    """
    if not published:
        return
    command = ["cargo", "package", "--manifest-path", str(root / "Cargo.toml"),
               "--target-dir", str(target), "--no-verify", "--locked"]
    for package in packages:
        command.extend(["--package", package["name"]])
    print("Package selected crates to compare published versions with this checkout.", flush=True)
    subprocess.run(command, cwd=root, check=True)
    changed = []
    for package in packages:
        name, version = package["name"], package["version"]
        if name not in published:
            continue
        local_path = Path(target) / "package" / f"{name}-{version}.crate"
        local = crate_files(local_path.read_bytes(), name, version)
        remote = crate_files(registry_crate(name, version), name, version)
        manifests = [files.pop("Cargo.toml", None) for files in (local, remote)]
        differing = sorted(path for path in local.keys() | remote.keys()
                           if local.get(path) != remote.get(path))
        if None in manifests:
            if manifests[0] != manifests[1]:
                differing.append("Cargo.toml (missing)")
        elif manifest_contract(manifests[0], name, version) != manifest_contract(manifests[1], name, version):
            differing.append("Cargo.toml (resolved dependencies or build settings)")
        if differing:
            changed.append(f"{name} {version} ({', '.join(differing)})")
        else:
            print(f"Published sources match: {name} {version}", flush=True)
    if changed:
        raise ReleaseError("Already published versions differ from this checkout: " + "; ".join(changed)
                           + ". Bump each changed crate's version and the requirements on it.")


def output_path(root, path):
    if path is None:
        return None
    path = Path(path).resolve()
    if path.is_relative_to(root.resolve()):
        raise ReleaseError("Write release receipts outside the checkout.")
    return path


def save_receipt(path, receipt):
    if path is not None:
        path.parent.mkdir(parents=True, exist_ok=True)
        temporary = path.with_name(path.name + ".tmp")
        temporary.write_text(json.dumps(receipt, indent=2) + "\n")
        temporary.replace(path)


def validate_receipt(path, head, packages):
    try:
        receipt = json.loads(Path(path).read_text())
        expected = [(p["name"], p["version"]) for p in packages]
        actual = [(p["name"], p["version"]) for p in receipt["packages"]]
        valid = (receipt["schema_version"] == 2
                 and receipt["commit"] == head
                 and receipt["verification_passed"] is True
                 and actual == expected
                 and all(p["registry_status"] in ("available", "absent")
                         for p in receipt["packages"]))
    except (OSError, ValueError, KeyError, TypeError):
        valid = False
    if not valid:
        raise ReleaseError("The verification receipt must match this commit, selection, and ordered crate versions.")


def observe_package(record, receipt, output):
    try:
        status = registry_version(record["name"], record["version"])
        record["registry_status"] = status
        if status == "yanked":
            raise ReleaseError(f"{record['name']} {record['version']} is yanked. Prepare a new version instead.")
        if status == "available":
            record["result"] = "previously_available"
    except ReleaseError:
        record["result"] = "failed"
        save_receipt(output, receipt)
        raise
    save_receipt(output, receipt)
    return status


def run_release(root, publish=False, plan=False,
                output=None, publish_verified=None):
    head = git(root, "rev-parse", "HEAD")
    check_checkout(root, head)
    packages, upstream = release_packages(root)
    output = output_path(root, output)
    if publish_verified is not None:
        validate_receipt(publish_verified, head, packages)
    publishing = publish or publish_verified is not None
    receipt = {"schema_version": 2, "commit": head,
               "verification_passed": publish_verified is not None,
               "packages": [{"name": p["name"], "version": p["version"],
                             "registry_status": "unknown", "result": "remaining"}
                            for p in packages]}
    save_receipt(output, receipt)
    print(f"Release commit: {head}", flush=True)
    print("Mode: " + ("plan only" if plan else "publish" if publishing else "dry run"), flush=True)
    missing = []
    published = set()
    for name, version in upstream:
        status = registry_version(name, version)
        print(f"Upstream: {name} {version}: {status}", flush=True)
        if status != "available":
            missing.append(f"{name} {version} ({status})")
    for package, record in zip(packages, receipt["packages"]):
        name, version = package["name"], package["version"]
        status = observe_package(record, receipt, output)
        print(f"Release: {name} {version}: {status}", flush=True)
        if status == "available":
            published.add(name)
    if missing:
        raise ReleaseError("Publish the required upstream versions first: " + ", ".join(missing) + ".")
    if plan:
        return
    # A fresh target directory belongs exclusively to this invocation. No shared
    # dev.py build lease or source-tree target is touched by Cargo packaging.
    with tempfile.TemporaryDirectory(prefix="wallet-crate-release-") as target:
        # A verified receipt already passed this check for the same commit.
        if publish_verified is None:
            check_checkout(root, head)
            check_published_sources(root, Path(target) / "published-sources", packages, published)
        if not publishing:
            # Cargo overlays all selected .crate archives on the registry while
            # verifying, so unpublished workspace versions can resolve each other.
            # Include published versions too: the goal is to verify this checkout,
            # which check_published_sources has matched against those archives.
            command = ["cargo", "publish", "--manifest-path", str(root / "Cargo.toml"),
                       "--registry", "crates-io", "--target-dir", target,
                       "--dry-run", "--keep-going", "--locked"]
            for package in packages:
                command.extend(["--package", package["name"]])
            check_checkout(root, head)
            print("Verify all selected release packages together.", flush=True)
            subprocess.run(command, cwd=root, check=True)
            check_checkout(root, head)
            receipt["verification_passed"] = True
            save_receipt(output, receipt)
            print("All selected release packages passed dry-run verification; nothing uploaded.", flush=True)
            return
        for package, record in zip(packages, receipt["packages"]):
            name, version = package["name"], package["version"]
            # Another publisher may have completed this version during verification.
            status = observe_package(record, receipt, output)
            if status == "available":
                print(f"Skip already published: {name} {version}", flush=True)
                continue
            check_checkout(root, head)
            command = ["cargo", "publish", "--manifest-path", str(package["path"]),
                       "--registry", "crates-io", "--target-dir", target, "--locked"]
            try:
                if publish_verified is not None:
                    command.append("--no-verify")
                else:
                    print(f"Verify package: {name} {version}", flush=True)
                    subprocess.run([*command, "--dry-run"], cwd=root, check=True)
                check_checkout(root, head)
                print(f"Upload: {name} {version}", flush=True)
                subprocess.run(command, cwd=root, check=True)
                record["result"] = "uploaded_unconfirmed"
                save_receipt(output, receipt)
                wait_for_publication(name, version)
                check_checkout(root, head)
                record["registry_status"] = "available"
                record["result"] = "published"
                save_receipt(output, receipt)
            except (ReleaseError, subprocess.CalledProcessError, OSError):
                if record["result"] != "uploaded_unconfirmed":
                    record["result"] = "failed"
                save_receipt(output, receipt)
                raise
    print("Selected crates published.", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--plan", action="store_true", help="Check registry prerequisites and print versions without building or uploading")
    mode.add_argument("--dry-run", action="store_true", help="Verify packages without uploading (the default)")
    mode.add_argument("--publish", action="store_true", help="Verify then upload each unpublished version to crates.io")
    mode.add_argument("--publish-verified", metavar="RECEIPT", help="Upload without recompiling after validating a successful receipt for this checkout")
    parser.add_argument("--output", type=Path, help="Write the release receipt and progress outside the checkout")
    args = parser.parse_args()
    try:
        run_release(ROOT, args.publish, args.plan,
                    output=args.output, publish_verified=args.publish_verified)
    except (ReleaseError, subprocess.CalledProcessError, OSError) as error:
        print(f"Release stopped: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
