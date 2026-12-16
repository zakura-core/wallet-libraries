#!/usr/bin/env python3
"""Check release permissions, summarize receipts and confirm trusted publication."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import urllib.request


REPOSITORY = "zakura-core/wallet-libraries"
PUBLISHERS = {"p0mvn", "ebfull", "czarcas7ic", "ValarDragon", "evan-forbes"}


def github_pages(path):
    return json.loads(subprocess.check_output(
        ["gh", "api", "--paginate", "--slurp", f"repos/{REPOSITORY}/{path}"], text=True))


def check_release_access(mode, context):
    if context["GITHUB_REPOSITORY"] != REPOSITORY or context["GITHUB_REF"] != "refs/heads/main":
        raise ValueError("Dispatch from the main branch in zakura-core/wallet-libraries.")
    # Reruns retain the original dispatcher's privileges even when another writer starts them.
    if mode == "publish" and (context.get("GITHUB_ACTOR") not in PUBLISHERS
                              or context.get("GITHUB_TRIGGERING_ACTOR") not in PUBLISHERS):
        raise ValueError("Only release maintainers can start or rerun a publication.")
    check_environment()


def check_environment():
    path = "environments/crates-io"
    environment = github_pages(path)[0]
    policy = environment["deployment_branch_policy"]
    branches = [branch for page in github_pages(f"{path}/deployment-branch-policies?per_page=100")
                for branch in page["branch_policies"]]
    rules = {rule["type"] for rule in environment["protection_rules"]}
    if ("branch_policy" not in rules
            or policy != {"protected_branches": False, "custom_branch_policies": True}
            or [(b["name"], b["type"]) for b in branches] != [("main", "branch")]):
        raise ValueError("Restrict the crates-io environment to the main branch only.")

    # Keep existing releases working while the administrator sets up code owner review.
    if "required_reviewers" in rules:
        return
    if environment.get("can_admins_bypass") is not False:
        raise ValueError("Disable administrator bypass for the crates-io environment.")
    main_rules = github_pages("rules/branches/main")
    if not any(rule["type"] == "pull_request" and rule["parameters"].get("require_code_owner_review") is True
               for page in main_rules for rule in page):
        raise ValueError("Require code owner review in the main branch ruleset before removing reviewers.")


def summarize(receipt):
    rows = ["## Crate release", "", f"Commit: `{receipt['commit']}`", "",
            "Package verification: " + ("passed" if receipt["verification_passed"] else "not completed"),
            "", "| Crate | Version | Registry | Result |", "| --- | --- | --- | --- |"]
    for package in receipt["packages"]:
        rows.append(f"| `{package['name']}` | `{package['version']}` | "
                    f"{package['registry_status']} | {package['result']} |")
    rows.extend(["", "If publication stopped, rerun from this same commit. "
                 "Available versions will be skipped; crate versions cannot be overwritten."])
    return "\n".join(rows) + "\n"


def registry_record(name, version):
    request = urllib.request.Request(
        f"https://crates.io/api/v1/crates/{name}/{version}",
        headers={"User-Agent": "wallet-libraries-release-ci"})
    with urllib.request.urlopen(request, timeout=20) as response:
        return json.load(response)["version"]


def confirm_publication(receipt, repository, run_id, commit):
    if repository != REPOSITORY or receipt["commit"] != commit:
        raise ValueError("Publication confirmation must match this repository and release commit.")
    errors = []
    for package in receipt["packages"]:
        result = package["result"]
        if result not in ("previously_available", "published", "uploaded_unconfirmed"):
            errors.append(f"{package['name']} {package['version']}: {result}")
            continue
        try:
            version = registry_record(package["name"], package["version"])
            if version["yanked"]:
                raise ValueError("version is yanked")
            if result != "previously_available":
                attestation = version.get("trustpub_data") or {}
                actual = (attestation.get("provider"), attestation.get("repository"),
                          str(attestation.get("run_id")), attestation.get("sha"))
                if actual != ("github", repository, str(run_id), commit):
                    raise ValueError("registry publication is not attributed to this workflow run and commit")
            print(f"Confirmed {package['name']} {package['version']}: {result}")
        except (OSError, ValueError, KeyError, TypeError) as error:
            errors.append(f"{package['name']} {package['version']}: {error}")
    if errors:
        raise ValueError("Publication is incomplete:\n" + "\n".join(errors))


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_subparsers(dest="mode", required=True)
    access = modes.add_parser("check-access")
    access.add_argument("operation", choices=("verify", "publish"))
    summary = modes.add_parser("summary")
    summary.add_argument("receipt", type=Path)
    confirm = modes.add_parser("confirm")
    confirm.add_argument("receipt", type=Path)
    confirm.add_argument("--repository", required=True)
    confirm.add_argument("--run-id", required=True)
    confirm.add_argument("--commit", required=True)
    args = parser.parse_args(argv)
    try:
        if args.mode == "check-access":
            check_release_access(args.operation, os.environ)
            return 0
        receipt = json.loads(args.receipt.read_text())
        if args.mode == "summary":
            print(summarize(receipt), end="")
        else:
            confirm_publication(receipt, args.repository, args.run_id, args.commit)
    except (OSError, ValueError, KeyError, TypeError, subprocess.CalledProcessError) as error:
        print(f"Release CI stopped: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
