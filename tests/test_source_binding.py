import importlib.util
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CHALLENGE = Path("/Users/odin/Documents/coding with codin/ecdsafail-64f-q1263-rebase-codex")
EXPECTED_COMMIT = "7eae1860027d9cc8b311d08d95c2b8b7f9ea0f89"
EXPECTED_TREE = "35f7f7dda756748daaebd2e0f0bcf2d81fc473d2"
EXPECTED_PARENT = "64f9aaa510b338041bc15d54b32c97fc2f1f5442"
EXPECTED_PARENT_TREE = "ee4501ca7700ca90227d0ccb0ea109f9f0a4d2e7"
PINGPONG_PATH = "src/point_add/pingpong_div.rs"
ROUTE_PATH = "src/point_add/mod.rs"
GENERATED = ROOT / "generated/7eae186-694-693-binding.rs"
SPEC = importlib.util.spec_from_file_location("extract_binding", ROOT / "tools/extract_source_binding.py")
mod = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(mod)


class BindingTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.pingpong_source = subprocess.check_output(
            ["git", "-C", str(CHALLENGE), "show", f"{EXPECTED_COMMIT}:{PINGPONG_PATH}"],
            text=True,
        )
        cls.route_source = subprocess.check_output(
            ["git", "-C", str(CHALLENGE), "show", f"{EXPECTED_COMMIT}:{ROUTE_PATH}"],
            text=True,
        )

    def clone_challenge(self, destination: Path) -> None:
        subprocess.run(
            ["git", "clone", "--quiet", "--shared", str(CHALLENGE), str(destination)],
            check=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )

    def test_exact_q1263_candidate_binding(self):
        binding = mod.extract_binding(CHALLENGE, 694, 693)
        self.assertEqual(binding["source_commit"], EXPECTED_COMMIT)
        self.assertEqual(binding["source_tree"], EXPECTED_TREE)
        self.assertEqual(binding["source_parent_commit"], EXPECTED_PARENT)
        self.assertEqual(binding["source_parent_tree"], EXPECTED_PARENT_TREE)
        self.assertEqual(binding["candidate_nonce"], 1200595782693)
        self.assertEqual(binding["rounds_default"], 704)
        self.assertEqual((binding["rounds_div"], binding["rounds_mul"]), (694, 693))
        self.assertEqual((binding["fold_div"], binding["fold_mul"]), (54, 53))
        self.assertEqual((binding["flag_compare"], binding["chunk_compare"]), (22, 22))
        self.assertEqual(len(binding["width_schedule"]), 704)
        self.assertEqual(binding["width_schedule"][-4:], [8, 8, 8, 8])
        self.assertEqual(len(binding["width_repair"]), 100)
        self.assertEqual(binding["width_repair"], sorted(set(binding["width_repair"])))

    def test_generic_s2_source_blocks_are_exactly_bound(self):
        mod.validate_generic_s2_source(self.pingpong_source)

    def test_generic_s2_selector_mutation_fails(self):
        mutant = self.pingpong_source.replace(
            'std::env::var_os("SUB4_PP_ELIDE_GENERIC_S2") {\n'
            '        None => true,\n'
            '        Some(value) if value == "0" => false,\n'
            '        Some(value) if value == "1" => true,',
            'std::env::var_os("SUB4_PP_ELIDE_GENERIC_S2") {\n'
            '        None => true,\n'
            '        Some(value) if value == "0" => false,\n'
            '        Some(value) if value == "1" => false,',
            1,
        )
        self.assertNotEqual(mutant, self.pingpong_source)
        with self.assertRaisesRegex(ValueError, "generic_s2 selector exact binding"):
            mod.validate_generic_s2_source(mutant)

    def test_generic_s2_function_mutation_fails(self):
        mutant = self.pingpong_source.replace(
            "    b.cx(source[1], host);\n}",
            "    b.cx(source[2], host);\n}",
            1,
        )
        self.assertNotEqual(mutant, self.pingpong_source)
        with self.assertRaisesRegex(ValueError, "generic_s2 local host exact binding"):
            mod.validate_generic_s2_source(mutant)

    def test_duplicate_or_missing_declaration_fails(self):
        source = self.pingpong_source
        with self.assertRaisesRegex(ValueError, "ROUNDS_DEFAULT.*exactly once"):
            mod.extract_pingpong(source + "\nconst ROUNDS_DEFAULT: usize = 704;\n")
        with self.assertRaisesRegex(ValueError, "WIDTH_REPAIR.*exactly once"):
            mod.extract_pingpong(source.replace("const WIDTH_REPAIR", "const WIDTH_REPAIR_REMOVED", 1))

    def test_rescale_semantics_mutation_fails(self):
        source = self.pingpong_source
        mutant = source.replace('is_ok_and(|v| v == "0")', 'is_ok_and(|v| v == "1")', 1)
        with self.assertRaisesRegex(ValueError, "rescale default"):
            mod.extract_pingpong(mutant)

    def test_dirty_checkout_cannot_change_parsed_source_bytes(self):
        with tempfile.TemporaryDirectory(prefix="binding-dirty-") as temporary:
            clone = Path(temporary) / "challenge"
            self.clone_challenge(clone)
            pingpong = clone / PINGPONG_PATH
            route = clone / ROUTE_PATH
            pingpong.write_text(
                pingpong.read_text().replace(
                    "const ROUNDS_DEFAULT: usize = 704;",
                    "const ROUNDS_DEFAULT: usize = 703;",
                    1,
                )
            )
            route.write_text(
                route.read_text().replace(
                    'set_default_env("SUB4_PP_REPLAY_FOLD_WINDOW", "54");',
                    'set_default_env("SUB4_PP_REPLAY_FOLD_WINDOW", "55");',
                    1,
                )
            )
            subprocess.run(
                ["git", "-C", str(clone), "add", PINGPONG_PATH], check=True
            )

            dirty = mod.extract_binding(clone, 694, 693)
            clean = mod.extract_binding(CHALLENGE, 694, 693)

            self.assertEqual(dirty, clean)

    def test_different_source_commit_is_rejected(self):
        with tempfile.TemporaryDirectory(prefix="binding-commit-") as temporary:
            clone = Path(temporary) / "challenge"
            self.clone_challenge(clone)
            (clone / "review-marker").write_text("different tree\n")
            subprocess.run(["git", "-C", str(clone), "add", "review-marker"], check=True)
            subprocess.run(
                [
                    "git",
                    "-C",
                    str(clone),
                    "-c",
                    "user.name=Binding Test",
                    "-c",
                    "user.email=binding@example.invalid",
                    "commit",
                    "--quiet",
                    "-m",
                    "different source",
                ],
                check=True,
            )

            with self.assertRaisesRegex(ValueError, "source commit"):
                mod.extract_binding(clone, 694, 693)

    def test_commit_replace_ref_is_ignored(self):
        with tempfile.TemporaryDirectory(prefix="binding-tree-") as temporary:
            clone = Path(temporary) / "challenge"
            self.clone_challenge(clone)
            (clone / "review-marker").write_text("replacement tree\n")
            subprocess.run(["git", "-C", str(clone), "add", "review-marker"], check=True)
            subprocess.run(
                [
                    "git",
                    "-C",
                    str(clone),
                    "-c",
                    "user.name=Binding Test",
                    "-c",
                    "user.email=binding@example.invalid",
                    "commit",
                    "--quiet",
                    "-m",
                    "replacement tree",
                ],
                check=True,
            )
            replacement = subprocess.check_output(
                ["git", "-C", str(clone), "rev-parse", "HEAD"], text=True
            ).strip()
            subprocess.run(
                ["git", "-C", str(clone), "replace", EXPECTED_COMMIT, replacement],
                check=True,
            )
            subprocess.run(
                ["git", "-C", str(clone), "checkout", "--quiet", "--detach", EXPECTED_COMMIT],
                check=True,
            )

            self.assertEqual(
                mod.extract_binding(clone, 694, 693),
                mod.extract_binding(CHALLENGE, 694, 693),
            )

    def test_non_exact_round_geometry_is_rejected(self):
        for rounds_div, rounds_mul in ((693, 693), (694, 694), (695, 692)):
            with self.subTest(rounds_div=rounds_div, rounds_mul=rounds_mul):
                with self.assertRaisesRegex(ValueError, "round geometry"):
                    mod.extract_binding(CHALLENGE, rounds_div, rounds_mul)

    def test_checked_in_binding_matches_exact_regeneration(self):
        expected = mod.render(mod.extract_binding(CHALLENGE, 694, 693))
        self.assertEqual(GENERATED.read_text(), expected)

    def test_width_schedule_entry_mutation_fails(self):
        mutant = self.pingpong_source.replace(
            "const WIDTH_SCHEDULE: [u16; 700] = [258,",
            "const WIDTH_SCHEDULE: [u16; 700] = [259,",
            1,
        )
        self.assertNotEqual(mutant, self.pingpong_source)
        with self.assertRaisesRegex(ValueError, "WIDTH_SCHEDULE exact binding"):
            mod.extract_pingpong(mutant)

    def test_width_repair_index_mutation_fails(self):
        mutant = self.pingpong_source.replace(
            "const WIDTH_REPAIR: [u16; 100] = [\n    18, 19,",
            "const WIDTH_REPAIR: [u16; 100] = [\n    17, 19,",
            1,
        )
        self.assertNotEqual(mutant, self.pingpong_source)
        with self.assertRaisesRegex(ValueError, "WIDTH_REPAIR exact binding"):
            mod.extract_pingpong(mutant)

    def test_rounds_default_mutation_fails(self):
        mutant = self.pingpong_source.replace(
            "const ROUNDS_DEFAULT: usize = 704;",
            "const ROUNDS_DEFAULT: usize = 703;",
            1,
        )
        self.assertNotEqual(mutant, self.pingpong_source)
        with self.assertRaisesRegex(ValueError, "ROUNDS_DEFAULT exact binding"):
            mod.extract_pingpong(mutant)

    def test_fold_width_mutation_fails(self):
        mutant = self.route_source.replace(
            'set_default_env("SUB4_PP_REPLAY_FOLD_WINDOW", "54");',
            'set_default_env("SUB4_PP_REPLAY_FOLD_WINDOW", "55");',
            1,
        )
        self.assertNotEqual(mutant, self.route_source)
        with self.assertRaisesRegex(ValueError, "SUB4_PP_REPLAY_FOLD_WINDOW exact binding"):
            mod.default_env(mutant, "SUB4_PP_REPLAY_FOLD_WINDOW")

    def test_value_width_fallback_mutation_fails(self):
        mutant = self.pingpong_source.replace(
            "        return 8;\n    }\n    value_width_linear(round)",
            "        return 9;\n    }\n    value_width_linear(round)",
            1,
        )
        self.assertNotEqual(mutant, self.pingpong_source)
        with self.assertRaisesRegex(ValueError, "value_width fallback"):
            mod.extract_pingpong(mutant)


if __name__ == "__main__":
    unittest.main()
