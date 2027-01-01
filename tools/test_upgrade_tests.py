"""Offline checks for the hosted upgrade test runner."""
import hashlib
import io
import os
from pathlib import Path
import subprocess
import tarfile
import tempfile
import unittest
from unittest.mock import call, patch

import upgrade_tests


class UpgradeTests(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.directory = Path(work.name)
        self.payload = self.directory / "archive"
        self.manifest = self.directory / "SHA256SUMS"
        self.payload.write_bytes(b"release")
        self.digest = hashlib.sha256(b"release").hexdigest()
        self.manifest.write_text(f"{self.digest}  archive\n")

    def verified_asset(self, payload):
        with patch.object(upgrade_tests, "download", side_effect=[self.manifest, payload]):
            return upgrade_tests.verified_asset("0.1.20", "archive", self.directory)

    def test_release_assets_require_one_matching_published_checksum(self):
        self.assertEqual(self.verified_asset(self.payload), self.payload)
        self.payload.write_bytes(b"corrupt")
        with self.assertRaisesRegex(ValueError, "checksum mismatch"):
            self.verified_asset(self.payload)
        for entries in ("", f"{self.digest}  another-archive\n",
                        self.manifest.read_text() * 2):
            with self.subTest(entries=entries):
                self.manifest.write_text(entries)
                with self.assertRaisesRegex(ValueError, "one checksum"):
                    self.verified_asset(self.payload)

    def test_only_an_unlisted_missing_asset_can_be_skipped(self):
        with self.assertRaisesRegex(ValueError, "listed but unavailable"):
            self.verified_asset(None)
        self.manifest.write_text("")
        self.assertIsNone(self.verified_asset(None))
        with patch.object(upgrade_tests, "download", return_value=None):
            with self.assertRaisesRegex(ValueError, "SHA256SUMS"):
                upgrade_tests.verified_asset("0.1.20", "archive", self.directory)

    def test_extracts_only_the_expected_regular_executable(self):
        member = "cqlmatic-v0.1.20/cqlmatic-linux-x86_64"
        result = self.directory / "cqlmatic"
        with tarfile.open(self.payload, "w:gz") as archive:
            for name in ("unexpected/cqlmatic-linux-x86_64", member):
                entry = tarfile.TarInfo(name)
                entry.size = 7
                archive.addfile(entry, io.BytesIO(b"release"))
        upgrade_tests.extract_binary(self.payload, member, result)
        self.assertEqual(result.read_bytes(), b"release")
        self.assertTrue(result.stat().st_mode & 0o100)
        for name, member_type in ((member, tarfile.SYMTYPE), ("other", tarfile.REGTYPE)):
            with self.subTest(name=name, member_type=member_type):
                with tarfile.open(self.payload, "w:gz") as archive:
                    entry = tarfile.TarInfo(name)
                    entry.type = member_type
                    entry.linkname = "/usr/bin/false"
                    archive.addfile(entry)
                with self.assertRaisesRegex(ValueError, "regular executable"):
                    upgrade_tests.extract_binary(self.payload, member, result)

    def test_runs_exact_cases_and_rejects_a_missing_or_different_result(self):
        expected = ["module::a", "module::ab"]
        output = "test module::a ... ok\ntest module::ab ... ok\n"
        completed = subprocess.CompletedProcess([], 0, stdout=output)
        with patch.object(upgrade_tests.subprocess, "run", return_value=completed) as run:
            upgrade_tests.run_cases(self.payload, expected, {"writer": "release"})
            self.assertEqual(run.call_args.args[0], [
                self.payload, "--ignored", "--exact", "--format", "pretty", *expected,
            ])
            self.assertEqual(run.call_args.kwargs["env"], {"writer": "release"})
        for incomplete in ("", "test module::a ... ok\n",
                           "test module::a ... ok\ntest module::b ... ok\n"):
            with self.subTest(output=incomplete):
                completed = subprocess.CompletedProcess([], 0, stdout=incomplete)
                with patch.object(upgrade_tests.subprocess, "run", return_value=completed):
                    with self.assertRaisesRegex(ValueError, "did not pass"):
                        upgrade_tests.run_cases(self.payload, expected, {})

    def test_routes_each_case_to_its_release_inputs(self):
        archive_case = "genuine_version_0120_upgrade"
        hosted_case = "genuine_version_020_timed_out_attempt_allows_unrelated_scout"
        earlier_case = "genuine_earlier_upgrade"
        policy_case = "exhaustive_policy_routes"
        writer_case = "genuine_previous_release_resumes"
        missing_fixture_case = "genuine_version_0119_native_full_checkpoint_adoption"
        history_cases = [
            "genuine_version_020_native_full_checkpoint_adoption",
            "genuine_version_020_native_proof_negative_controls",
            "genuine_version_020_retained_one_shot_inventory_survives_upgrade",
        ]
        cases = [archive_case, hosted_case, earlier_case, policy_case, writer_case]
        inventory = self.directory / "inventory_upgrade"
        history = self.directory / "native_history"
        binary = self.directory / "cqlmatic-0.2.0"
        manifest = self.directory / "Cargo.toml"
        fixture_env = "CQLMATIC_V020_NATIVE_HISTORY_DIR"
        output = io.StringIO()

        with (
            patch.dict(os.environ, {
                upgrade_tests.PREVIOUS_MANIFEST: "stale", fixture_env: str(self.directory),
            }, clear=True),
            patch.object(upgrade_tests.platform, "system", return_value="Linux"),
            patch.object(upgrade_tests.platform, "machine", return_value="x86_64"),
            patch.object(upgrade_tests, "build_harnesses", return_value={
                ("inventory_upgrade", "test"): inventory, ("native_history", "test"): history,
            }),
            patch.object(upgrade_tests, "ignored_cases", side_effect=[
                cases, [missing_fixture_case, *history_cases],
            ]),
            patch.object(upgrade_tests, "release_binary", side_effect=[
                self.payload, binary, None, self.payload,
            ]) as asset,
            patch.object(upgrade_tests, "previous_manifest", return_value=manifest),
            patch.object(upgrade_tests, "run_cases") as run,
            patch("sys.stdout", output),
        ):
            upgrade_tests.main()

        self.assertEqual(
            [entry.args[0] for entry in asset.call_args_list], ["0.1.20", "0.2.0", "0.1.6", "0.1.7"],
        )
        common_env = run.call_args_list[0].args[2]
        self.assertNotIn(upgrade_tests.PREVIOUS_MANIFEST, common_env)
        self.assertEqual(common_env["CQLMATIC_V0120_BINARY"], str(self.payload))
        self.assertEqual(common_env["CQLMATIC_V020_BINARY"], str(binary))
        self.assertEqual(common_env[fixture_env], str(self.directory))
        self.assertEqual(run.call_args_list, [
            call(inventory, [archive_case, hosted_case, policy_case], common_env),
            call(inventory, [writer_case], {**common_env, upgrade_tests.PREVIOUS_MANIFEST: str(manifest)}),
            call(history, history_cases, common_env),
        ])
        self.assertIn(f"SKIP {earlier_case}: no Linux x86_64 archive for 0.1.6", output.getvalue())
        self.assertIn(f"SKIP {missing_fixture_case}: CQLMATIC_V0119_NATIVE_HISTORY_DIR was not supplied",
                      output.getvalue())
        self.assertIn("7 passed, 2 explicitly skipped", output.getvalue())

    def test_routes_020_native_inputs_by_case(self):
        fixture = "CQLMATIC_V020_NATIVE_HISTORY_DIR"
        for target, case, versions in (
            ("cqlmatic", "import_reuses_retained_pack_and_proof_after_upgrade", ()),
            ("native_history", "native_full_checkpoint_adoption", ()),
            ("native_history", "native_proof_negative_controls", ()),
            ("native_history", "retained_one_shot_inventory_survives_upgrade", ("0.2.0",)),
        ):
            with self.subTest(case=case):
                self.assertEqual(
                    upgrade_tests.requirements(target, f"module::genuine_version_020_{case}"),
                    (versions, fixture),
                )
