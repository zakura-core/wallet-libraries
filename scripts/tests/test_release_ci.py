import importlib.util
from pathlib import Path
import unittest
from unittest.mock import patch


spec = importlib.util.spec_from_file_location("release_ci", Path(__file__).parents[1] / "release-ci.py")
ci = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ci)
SHA = "a" * 40


class ReleaseAccessTests(unittest.TestCase):
    def setUp(self):
        self.context = {"GITHUB_REPOSITORY": ci.REPOSITORY, "GITHUB_REF": "refs/heads/main",
                        "GITHUB_ACTOR": "p0mvn", "GITHUB_TRIGGERING_ACTOR": "p0mvn"}

    def test_publishers_own_the_release_controls(self):
        self.assertEqual(ci.PUBLISHERS, {"p0mvn", "ebfull", "czarcas7ic", "ValarDragon", "evan-forbes"})
        owners = {}
        for line in (Path(__file__).parents[2] / ".github/CODEOWNERS").read_text().splitlines():
            if line.strip() and not line.lstrip().startswith("#"):
                path, *logins = line.split()
                owners[path] = set(logins)
        for path in ("/.github/CODEOWNERS", "/.github/workflows/publish-crates.yml",
                     "/scripts/release-ci.py", "/scripts/publish-crates.py", "/scripts/dependency_boundary.py"):
            self.assertEqual(owners[path], {f"@{login}" for login in ci.PUBLISHERS})

    def test_every_maintainer_can_publish_or_retry_another_maintainers_run(self):
        for actor in ci.PUBLISHERS:
            for retry in ci.PUBLISHERS:
                with self.subTest(actor=actor, retry=retry), patch.object(ci, "check_environment") as check:
                    ci.check_release_access("publish", dict(self.context, GITHUB_ACTOR=actor,
                                                            GITHUB_TRIGGERING_ACTOR=retry))
                    check.assert_called_once_with()

    def test_other_writers_can_verify_but_cannot_start_or_retry_publication(self):
        for actor, retry in (("writer", "writer"), ("writer", "p0mvn"), ("ebfull", "writer"),
                             ("", "p0mvn"), ("ValarDragon", "")):
            context = dict(self.context, GITHUB_ACTOR=actor, GITHUB_TRIGGERING_ACTOR=retry)
            with self.subTest(actor=actor, retry=retry), patch.object(ci, "check_environment") as check:
                with self.assertRaisesRegex(ValueError, "Only release maintainers"):
                    ci.check_release_access("publish", context)
                check.assert_not_called()
                ci.check_release_access("verify", context)
                check.assert_called_once_with()

    def test_wrong_repository_branch_or_tag_is_rejected(self):
        for changes in ({"GITHUB_REPOSITORY": "other/repo"}, {"GITHUB_REF": "refs/heads/dev"},
                        {"GITHUB_REF": "refs/tags/main"}):
            with self.subTest(changes=changes), self.assertRaisesRegex(ValueError, "main branch"):
                ci.check_release_access("publish", dict(self.context, **changes))


class ReleaseEnvironmentTests(unittest.TestCase):
    def setUp(self):
        self.environment = {"can_admins_bypass": False, "protection_rules": [{"type": "branch_policy"}],
                            "deployment_branch_policy": {"protected_branches": False, "custom_branch_policies": True}}
        self.branches = [{"branch_policies": [{"name": "main", "type": "branch"}]}]
        self.rules = [{"type": "pull_request", "parameters": {"require_code_owner_review": True}}]

    def check(self):
        responses = [[self.environment], self.branches, [self.rules]]
        with patch.object(ci, "github_pages", side_effect=responses):
            ci.check_environment()

    def test_no_deployment_reviewer_requires_code_owner_review_and_no_bypass(self):
        self.check()
        self.environment["can_admins_bypass"] = True
        with self.assertRaisesRegex(ValueError, "administrator bypass"):
            self.check()
        self.environment["can_admins_bypass"] = False
        self.rules[0]["parameters"]["require_code_owner_review"] = False
        with self.assertRaisesRegex(ValueError, "code owner review"):
            self.check()
        self.rules = []
        with self.assertRaisesRegex(ValueError, "code owner review"):
            self.check()

    def test_existing_environment_still_works_during_rollout(self):
        self.environment["protection_rules"].append({"type": "required_reviewers"})
        self.environment["can_admins_bypass"] = True
        self.rules = []
        self.check()

    def test_only_the_main_branch_is_allowed_even_with_extra_policy_pages(self):
        for policies in ([], [{"name": "main", "type": "tag"}], [{"name": "*", "type": "branch"}]):
            self.branches = [{"branch_policies": policies}]
            with self.assertRaisesRegex(ValueError, "main branch only"):
                self.check()
        self.branches.append({"branch_policies": [{"name": "main", "type": "branch"}]})
        with self.assertRaisesRegex(ValueError, "main branch only"):
            self.check()


class ReleaseCiTests(unittest.TestCase):
    def receipt(self, result="published"):
        return {"commit": SHA, "verification_passed": True,
                "packages": [{"name": "example", "version": "1.0.0", "registry_status": "available", "result": result}]}

    def version(self, **changes):
        version = {"yanked": False, "trustpub_data": {"provider": "github", "repository": ci.REPOSITORY,
                                                    "run_id": 10, "sha": SHA}}
        version.update(changes)
        return version

    def test_new_versions_require_this_runs_registry_attribution(self):
        for attestation in (None, {"provider": "github", "repository": "other/repo", "run_id": 10, "sha": SHA},
                            {"provider": "github", "repository": ci.REPOSITORY, "run_id": 11, "sha": SHA},
                            {"provider": "github", "repository": ci.REPOSITORY, "run_id": 10, "sha": "b" * 40}):
            with self.subTest(attestation=attestation), patch.object(ci, "registry_record", return_value=self.version(trustpub_data=attestation)):
                with self.assertRaises(ValueError):
                    ci.confirm_publication(self.receipt(), ci.REPOSITORY, "10", SHA)
        with patch.object(ci, "registry_record", return_value=self.version()):
            ci.confirm_publication(self.receipt(), ci.REPOSITORY, "10", SHA)

    def test_existing_versions_are_confirmed_without_claiming_this_run_published_them(self):
        with patch.object(ci, "registry_record", return_value=self.version(trustpub_data=None)):
            ci.confirm_publication(self.receipt("previously_available"), ci.REPOSITORY, "10", SHA)

    def test_yanked_and_missing_versions_fail_confirmation(self):
        with patch.object(ci, "registry_record", return_value=self.version(yanked=True)):
            with self.assertRaises(ValueError):
                ci.confirm_publication(self.receipt(), ci.REPOSITORY, "10", SHA)
        with patch.object(ci, "registry_record", side_effect=OSError("unavailable")):
            with self.assertRaises(ValueError):
                ci.confirm_publication(self.receipt(), ci.REPOSITORY, "10", SHA)

    def test_partial_publication_stays_incomplete(self):
        with patch.object(ci, "registry_record") as registry:
            with self.assertRaisesRegex(ValueError, "remaining"):
                ci.confirm_publication(self.receipt("remaining"), ci.REPOSITORY, "10", SHA)
            registry.assert_not_called()
        self.assertIn("remaining", ci.summarize(self.receipt("remaining")))


if __name__ == "__main__":
    unittest.main()
