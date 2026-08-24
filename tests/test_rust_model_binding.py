import hashlib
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
    def test_generated_binding_is_the_only_schedule(self):
        src = (ROOT / "pingpong_filter.rs").read_text()
        self.assertIn('include!("pingpong_binding.rs")', src)
        self.assertIn("fold_div", src)
        self.assertIn("fold_mul", src)
        self.assertNotIn("const BREAK_1: usize", src)
        self.assertNotIn('env_usize("SUB4_PP_ROUNDS", 700)', src)
        self.assertIn("WIDTH_REPAIR.binary_search", src)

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

    def run_installer(self, challenge: Path, binding: Path = BINDING):
        self.assertTrue(INSTALLER.is_file(), f"missing installer: {INSTALLER}")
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
        )

    def test_exact_head_install_is_idempotent_and_dependency_neutral(self):
        with tempfile.TemporaryDirectory(prefix="pingpong-install-") as temporary:
            challenge = Path(temporary) / "challenge"
            self.clone_challenge(challenge)

            first = self.run_installer(challenge)
            self.assertEqual(first.returncode, 0, first.stderr)
            watched = (
                challenge / "Cargo.toml",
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
            self.assertIsNone(re.search(r"^sha2\s*=", cargo, re.MULTILINE))
            self.assertEqual(
                (challenge / "src/bin/pingpong_filter.rs").read_bytes(),
                (ROOT / "pingpong_filter.rs").read_bytes(),
            )
            self.assertEqual(
                (challenge / "src/bin/pingpong_binding.rs").read_bytes(),
                BINDING.read_bytes(),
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


if __name__ == "__main__":
    unittest.main()
