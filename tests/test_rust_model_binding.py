import hashlib
import os
import re
import subprocess
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
BINDING = ROOT / "generated/522d002-694-693-binding.rs"
INSTALLER = ROOT / "tools/install_into_challenge.py"
CHALLENGE = Path("/Users/odin/Documents/coding with codin/ecdsafail-522-profile-codex")


class RustModelTests(unittest.TestCase):
    def test_readme_documents_exact_522_binding_and_fail_closed_install(self):
        readme = (ROOT / "README.md").read_text()
        self.assertIn("522d00296ab014b0f4d128915b53851516f17f4d", readme)
        self.assertIn("eab2326ce33549eceeb5c10aa64eae33f148b0ac", readme)
        self.assertIn("tools/install_into_challenge.py", readme)
        self.assertIn("SUB4_PP_ROUNDS=694", readme)
        self.assertIn("SUB4_PP_ROUNDS_MUL=693", readme)
        self.assertIn("--print-binding", readme)
        self.assertNotIn("frontier commit `8d7051b`", readme)

    def test_generated_binding_is_the_only_schedule(self):
        src = (ROOT / "pingpong_filter.rs").read_text()
        self.assertIn('include!("pingpong_binding.rs")', src)
        self.assertIn("fold_div", src)
        self.assertIn("fold_mul", src)
        self.assertNotIn("const BREAK_1: usize", src)
        self.assertNotIn('env_usize("SUB4_PP_ROUNDS", 700)', src)
        self.assertIn("WIDTH_REPAIR.binary_search", src)

    def test_bound_width_fails_closed_on_generated_shape_or_index_drift(self):
        src = (ROOT / "pingpong_filter.rs").read_text()
        self.assertIn("assert_eq!(bound::WIDTH_SCHEDULE.len(), bound::ROUNDS_DEFAULT)", src)
        self.assertIn("assert!(index < bound::WIDTH_SCHEDULE.len()", src)
        self.assertNotIn("WIDTH_SCHEDULE.get(index).copied().unwrap_or(8)", src)

    def test_exact_env_guards_cover_bound_geometry(self):
        src = (ROOT / "pingpong_filter.rs").read_text()
        self.assertIn("fn reject_unsupported_geometry_env()", src)
        for name in (
            "SUB4_PP_ROUNDS",
            "SUB4_PP_ROUNDS_MUL",
            "SUB4_PP_REPLAY_FOLD_WINDOW",
            "SUB4_PP_REPLAY_FOLD_WINDOW_MUL",
            "SUB4_PP_ENDPOINT_FOLD_WINDOW",
            "SUB4_PP_REPLAY_FLAG_COMPARE",
            "SUB4_PP_REPLAY_CHUNK_COMPARE",
            "SUB4_PINGPONG_LOW56_FOLD",
        ):
            with self.subTest(name=name):
                self.assertIn(name, src)
        self.assertNotIn("fn env_usize(", src)

    def test_candidate_round_env_is_required_before_runtime_build(self):
        src = (ROOT / "pingpong_filter.rs").read_text()
        self.assertIn(
            'require_exact_usize_env("SUB4_PP_ROUNDS", bound::ROUNDS_DIV);',
            src,
        )
        self.assertIn(
            'require_exact_usize_env("SUB4_PP_ROUNDS_MUL", bound::ROUNDS_MUL);',
            src,
        )
        self.assertLess(src.index("if print_binding {"), src.index("let m = Model::from_binding();"))

    def test_multiply_value_walkback_uses_the_common_source_fold(self):
        src = (ROOT / "pingpong_filter.rs").read_text()
        multiply = src.split("fn pingpong_multiply", 1)[1].split(
            "fn point_add_classical_traced", 1
        )[0]
        self.assertIn("smdapf(sign ^ 1, &src, &tgt, m.fold_mul", multiply)
        self.assertIn("walk_back_round", multiply)
        self.assertIn("wr, m.fold_div, m);", multiply)
        self.assertNotIn("wr, m.fold_mul, m);", multiply)

    def test_printed_binding_hash_is_pinned_to_generated_bytes(self):
        src = (ROOT / "pingpong_filter.rs").read_text()
        match = re.search(
            r'const BINDING_FILE_SHA256: &str = "([0-9a-f]{64})";', src
        )
        self.assertIsNotNone(match)
        self.assertEqual(hashlib.sha256(BINDING.read_bytes()).hexdigest(), match.group(1))


class InstallerTests(unittest.TestCase):
    def clone_challenge(self, destination: Path) -> None:
        subprocess.run(
            ["git", "clone", "--quiet", "--shared", str(CHALLENGE), str(destination)],
            check=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )

    def run_installer(
        self,
        challenge: Path,
        binding: Path = BINDING,
        *,
        inject_failure: str | None = None,
    ):
        self.assertTrue(INSTALLER.is_file(), f"missing installer: {INSTALLER}")
        env = os.environ.copy()
        if inject_failure is not None:
            env["PINGPONG_INSTALL_INJECT_FAILURE"] = inject_failure
        return subprocess.run(
            [
                "python3",
                str(INSTALLER),
                "--challenge",
                str(challenge),
                "--binding",
                str(binding),
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            env=env,
        )

    def test_exact_head_install_is_idempotent_with_minimal_sha2_lock_delta(self):
        with tempfile.TemporaryDirectory(prefix="pingpong-install-") as temporary:
            challenge = Path(temporary) / "challenge"
            self.clone_challenge(challenge)
            lock_before = (challenge / "Cargo.lock").read_bytes()
            lock_anchor = b' "ruint",\n "sha3",\n'
            self.assertEqual(lock_before.count(lock_anchor), 1)
            expected_lock = lock_before.replace(
                lock_anchor, b' "ruint",\n "sha2",\n "sha3",\n', 1
            )

            first = self.run_installer(challenge)
            self.assertEqual(first.returncode, 0, first.stderr)
            watched = (
                challenge / "Cargo.toml",
                challenge / "Cargo.lock",
                challenge / "src/bin/pingpong_filter.rs",
                challenge / "src/bin/pingpong_binding.rs",
            )
            first_bytes = {path: path.read_bytes() for path in watched}
            first_status = subprocess.check_output(
                ["git", "-C", str(challenge), "status", "--porcelain"], text=True
            )

            second = self.run_installer(challenge)
            self.assertEqual(second.returncode, 0, second.stderr)
            self.assertEqual(first_bytes, {path: path.read_bytes() for path in watched})
            self.assertEqual(
                first_status,
                subprocess.check_output(
                    ["git", "-C", str(challenge), "status", "--porcelain"],
                    text=True,
                ),
            )
            cargo = (challenge / "Cargo.toml").read_text()
            self.assertEqual(cargo.count('name = "pingpong_filter"'), 1)
            self.assertEqual(
                re.findall(r'^sha2 = "0\.10"$', cargo, re.MULTILINE),
                ['sha2 = "0.10"'],
            )
            self.assertEqual((challenge / "Cargo.lock").read_bytes(), expected_lock)
            self.assertEqual(
                (challenge / "src/bin/pingpong_filter.rs").read_bytes(),
                (ROOT / "pingpong_filter.rs").read_bytes(),
            )
            self.assertEqual(
                (challenge / "src/bin/pingpong_binding.rs").read_bytes(),
                BINDING.read_bytes(),
            )

    def test_exact_task2_install_is_a_supported_transactional_upgrade(self):
        with tempfile.TemporaryDirectory(prefix="pingpong-install-upgrade-") as temporary:
            challenge = Path(temporary) / "challenge"
            self.clone_challenge(challenge)
            cargo = (challenge / "Cargo.toml").read_text()
            cargo += (
                '\n[[bin]]\nname = "pingpong_filter"\n'
                'path = "src/bin/pingpong_filter.rs"\n'
            )
            (challenge / "Cargo.toml").write_text(cargo)
            bin_dir = challenge / "src/bin"
            bin_dir.mkdir(parents=True, exist_ok=True)
            previous_rust = subprocess.check_output(
                [
                    "git",
                    "-C",
                    str(ROOT),
                    "show",
                    "fa8e6876eb5e6dbf17a2f9f09e4fcbcf0b13e83a:pingpong_filter.rs",
                ]
            )
            (bin_dir / "pingpong_filter.rs").write_bytes(previous_rust)
            (bin_dir / "pingpong_binding.rs").write_bytes(BINDING.read_bytes())

            result = self.run_installer(challenge)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(
                (challenge / "src/bin/pingpong_filter.rs").read_bytes(),
                (ROOT / "pingpong_filter.rs").read_bytes(),
            )
            self.assertEqual(
                re.findall(
                    r'^sha2 = "0\.10"$',
                    (challenge / "Cargo.toml").read_text(),
                    re.MULTILINE,
                ),
                ['sha2 = "0.10"'],
            )

    def test_nonmatching_head_is_rejected_before_install(self):
        with tempfile.TemporaryDirectory(prefix="pingpong-install-head-") as temporary:
            challenge = Path(temporary) / "challenge"
            self.clone_challenge(challenge)
            subprocess.run(
                [
                    "git",
                    "-C",
                    str(challenge),
                    "-c",
                    "user.name=Binding Test",
                    "-c",
                    "user.email=binding@example.invalid",
                    "commit",
                    "--quiet",
                    "--allow-empty",
                    "-m",
                    "different source",
                ],
                check=True,
            )

            result = self.run_installer(challenge)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("challenge HEAD", result.stderr)
            self.assertFalse((challenge / "src/bin/pingpong_filter.rs").exists())

    def test_binding_bytes_must_match_the_pinned_hash(self):
        with tempfile.TemporaryDirectory(prefix="pingpong-install-binding-") as temporary:
            temporary_path = Path(temporary)
            challenge = temporary_path / "challenge"
            self.clone_challenge(challenge)
            mutant = temporary_path / "binding.rs"
            mutant.write_bytes(BINDING.read_bytes() + b"// mutation\n")

            result = self.run_installer(challenge, mutant)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("binding SHA-256", result.stderr)
            self.assertFalse((challenge / "src/bin/pingpong_filter.rs").exists())

    def test_staged_and_unstaged_point_add_mutations_are_rejected(self):
        for staged in (False, True):
            with self.subTest(staged=staged), tempfile.TemporaryDirectory(
                prefix="pingpong-install-dirty-source-"
            ) as temporary:
                challenge = Path(temporary) / "challenge"
                self.clone_challenge(challenge)
                source = challenge / "src/point_add/pingpong_div.rs"
                original = source.read_bytes()
                source.write_bytes(original + b"\n// installer dirt probe\n")
                if staged:
                    subprocess.run(
                        [
                            "git",
                            "-C",
                            str(challenge),
                            "add",
                            "src/point_add/pingpong_div.rs",
                        ],
                        check=True,
                    )

                result = self.run_installer(challenge)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("dirty challenge path", result.stderr)
                self.assertEqual(source.read_bytes(), original + b"\n// installer dirt probe\n")
                self.assertFalse((challenge / "src/bin/pingpong_filter.rs").exists())

    def test_mutated_installer_owned_paths_are_rejected_without_overwrite(self):
        for staged in (False, True):
            for relative in (
                "Cargo.toml",
                "Cargo.lock",
                "src/bin/pingpong_filter.rs",
                "src/bin/pingpong_binding.rs",
            ):
                with self.subTest(
                    relative=relative, staged=staged
                ), tempfile.TemporaryDirectory(
                    prefix="pingpong-install-owned-dirt-"
                ) as temporary:
                    challenge = Path(temporary) / "challenge"
                    self.clone_challenge(challenge)
                    installed = self.run_installer(challenge)
                    self.assertEqual(installed.returncode, 0, installed.stderr)
                    path = challenge / relative
                    dirty = path.read_bytes() + b"\n# unexpected user dirt\n"
                    path.write_bytes(dirty)
                    if staged:
                        subprocess.run(
                            ["git", "-C", str(challenge), "add", relative],
                            check=True,
                        )

                    result = self.run_installer(challenge)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn("unexpected installer-owned bytes", result.stderr)
                    self.assertEqual(path.read_bytes(), dirty)

    def test_preexisting_install_marker_is_rejected_even_when_excluded(self):
        with tempfile.TemporaryDirectory(prefix="pingpong-install-marker-") as temporary:
            challenge = Path(temporary) / "challenge"
            self.clone_challenge(challenge)
            exclude = challenge / ".git/info/exclude"
            exclude.write_text(exclude.read_text() + "\n.pingpong-filter-installing\n")
            marker = challenge / ".pingpong-filter-installing"
            marker.write_text("previous incomplete install\n")

            result = self.run_installer(challenge)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("incomplete installation marker", result.stderr)
            self.assertEqual(marker.read_text(), "previous incomplete install\n")
            self.assertFalse((challenge / "src/bin/pingpong_filter.rs").exists())

    def test_injected_publication_failure_rolls_back_every_output(self):
        for failure_point in (
            "after-rust",
            "after-binding",
            "after-cargo",
            "after-lock",
        ):
            with self.subTest(failure_point=failure_point), tempfile.TemporaryDirectory(
                prefix="pingpong-install-rollback-"
            ) as temporary:
                challenge = Path(temporary) / "challenge"
                self.clone_challenge(challenge)
                before = subprocess.check_output(
                    ["git", "-C", str(challenge), "status", "--porcelain"],
                    text=True,
                )
                cargo_before = (challenge / "Cargo.toml").read_bytes()
                lock_before = (challenge / "Cargo.lock").read_bytes()

                result = self.run_installer(
                    challenge, inject_failure=failure_point
                )
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(
                    f"injected publication failure {failure_point}", result.stderr
                )
                self.assertEqual(
                    subprocess.check_output(
                        ["git", "-C", str(challenge), "status", "--porcelain"],
                        text=True,
                    ),
                    before,
                )
                self.assertEqual((challenge / "Cargo.toml").read_bytes(), cargo_before)
                self.assertEqual((challenge / "Cargo.lock").read_bytes(), lock_before)
                self.assertFalse(
                    (challenge / ".pingpong-filter-installing").exists()
                )
                self.assertFalse(
                    (challenge / "src/bin/pingpong_filter.rs").exists()
                )
                self.assertFalse(
                    (challenge / "src/bin/pingpong_binding.rs").exists()
                )


if __name__ == "__main__":
    unittest.main()
