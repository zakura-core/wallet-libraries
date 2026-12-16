import importlib.util
from pathlib import Path
import tempfile
import tomllib
import unittest
from unittest.mock import patch


spec = importlib.util.spec_from_file_location(
    "published_wallet_upgrades", Path(__file__).parents[1] / "check-published-wallet-upgrades.py"
)
upgrades = importlib.util.module_from_spec(spec)
spec.loader.exec_module(upgrades)


class ConsumerDependenciesTests(unittest.TestCase):
    def consumer_manifest(self, root, version, common_source, patches=""):
        workspace = root / "workspace"
        probe = workspace / "scripts/probes/published_wallet_upgrades.rs"
        probe.parent.mkdir(parents=True)
        probe.write_text("fn main() {}\n")
        (workspace / "Cargo.lock").write_text("version = 4\n")
        packages = {
            "zcash_primitives": "zakura-primitives",
            "zcash_protocol": "zakura-protocol",
            "transparent": "zakura-transparent",
        }
        (workspace / "Cargo.toml").write_text(
            "[workspace.dependencies]\n" + "\n".join(
                f'{alias} = {{ package = "{package}", {common_source} }}'
                for alias, package in packages.items()
            ) + "\n" + patches
        )
        with patch.object(upgrades, "ROOT", workspace):
            consumer = upgrades.consumer(root / "consumers", version)
        return tomllib.loads((consumer / "Cargo.toml").read_text())

    def consumer_dependencies(self, root, version, common_source):
        return self.consumer_manifest(root, version, common_source)["dependencies"]

    def test_current_consumer_keeps_the_wallets_git_revision(self):
        revision = "7c6982448b5d52bf16d1c769bbd61551564f55bb"
        with tempfile.TemporaryDirectory() as directory:
            dependencies = self.consumer_dependencies(
                Path(directory), "current",
                f'version = "=4.0.0-rc1", git = "https://github.com/zakura-core/common.git", rev = "{revision}"',
            )
        for alias in ("zcash_primitives", "zcash_protocol", "transparent"):
            self.assertEqual(dependencies[alias]["version"], "=4.0.0-rc1")
            self.assertEqual(dependencies[alias]["git"], "https://github.com/zakura-core/common.git")
            self.assertEqual(dependencies[alias]["rev"], revision)

    def test_pinned_revision_allows_a_newer_compatible_prerelease(self):
        with tempfile.TemporaryDirectory() as directory:
            dependencies = self.consumer_dependencies(
                Path(directory), "current",
                'version = "7.0.0-alpha.2", git = "https://github.com/zakura-core/common.git", rev = "de283456"',
            )
        self.assertEqual(dependencies["transparent"]["version"], "7.0.0-alpha.2")

    def test_current_registry_consumer_does_not_double_the_exact_version_prefix(self):
        with tempfile.TemporaryDirectory() as directory:
            dependencies = self.consumer_dependencies(
                Path(directory), "current", 'version = "=4.0.0-rc1"'
            )
        for alias in ("zcash_primitives", "zcash_protocol", "transparent"):
            self.assertEqual(dependencies[alias]["version"], "=4.0.0-rc1")
            self.assertNotIn("git", dependencies[alias])

    def test_current_probe_preserves_exact_workspace_versions(self):
        for requirement in ("4.0.0-rc0", "=4.0.0-rc0"):
            with self.subTest(requirement=requirement), tempfile.TemporaryDirectory() as directory:
                dependencies = self.consumer_dependencies(
                    Path(directory), "current", f'version = "{requirement}"'
                )
            for alias in ("zcash_primitives", "zcash_protocol", "transparent"):
                self.assertEqual(dependencies[alias]["version"], "=4.0.0-rc0")

    PATCHES = (
        "[patch.crates-io]\n"
        'zakura-protocol = { git = "https://github.com/zakura-core/common", rev = "cf6f9e3c" }\n'
        'zakura-primitives = { path = "../common/crates/zcash_primitives" }\n'
    )

    def test_current_consumer_inherits_the_workspace_patches(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            manifest = self.consumer_manifest(root, "current", 'version = "7.0.1-rc.3"', self.PATCHES)
            patches = manifest["patch"]["crates-io"]
            self.assertEqual(
                patches["zakura-protocol"],
                {"git": "https://github.com/zakura-core/common", "rev": "cf6f9e3c"},
            )
            # The consumer lives elsewhere, so a path patch is resolved from the workspace.
            self.assertEqual(
                patches["zakura-primitives"],
                {"path": str((root / "common/crates/zcash_primitives").resolve())},
            )

    def test_published_writer_does_not_take_the_workspace_patches(self):
        with tempfile.TemporaryDirectory() as directory:
            manifest = self.consumer_manifest(Path(directory), "rc9", 'version = "7.0.1-rc.3"', self.PATCHES)
        self.assertNotIn("patch", manifest)

    def test_current_consumer_has_no_patches_when_the_workspace_has_none(self):
        with tempfile.TemporaryDirectory() as directory:
            manifest = self.consumer_manifest(Path(directory), "current", 'version = "7.0.1-rc.3"')
        self.assertNotIn("patch", manifest)

    def test_alpha_writer_uses_the_lockfile_from_its_release(self):
        release_lock = b'version = 4\n# published alpha dependencies\n'
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            with patch.object(upgrades.subprocess, "check_output", return_value=release_lock) as git:
                self.consumer_dependencies(root, upgrades.PQ_WRITER, 'version = "7.0.0-alpha.4"')
            lock = root / "consumers" / upgrades.PQ_WRITER / "Cargo.lock"
            self.assertEqual(lock.read_bytes(), release_lock)
            git.assert_called_once_with(
                ["git", "show", f"{upgrades.PQ_WRITER_REV}:Cargo.lock"], cwd=root / "workspace"
            )

    def test_published_writer_keeps_its_original_registry_family(self):
        with tempfile.TemporaryDirectory() as directory:
            dependencies = self.consumer_dependencies(
                Path(directory), "rc9", 'version = "=4.0.0-rc1", git = "https://github.com/zakura-core/common.git"'
            )
        for alias in ("zcash_primitives", "zcash_protocol", "transparent"):
            self.assertEqual(dependencies[alias]["version"], "=3.0.0")
            self.assertNotIn("git", dependencies[alias])


if __name__ == "__main__":
    unittest.main()
