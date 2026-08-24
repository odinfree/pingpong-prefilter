import importlib.util
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CHALLENGE = Path("/Users/odin/Documents/coding with codin/ecdsafail-522-profile-codex")
SPEC = importlib.util.spec_from_file_location("extract_binding", ROOT / "tools/extract_source_binding.py")
mod = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(mod)


class BindingTests(unittest.TestCase):
    def test_exact_522_candidate_binding(self):
        binding = mod.extract_binding(CHALLENGE, 694, 693)
        self.assertEqual(binding["source_commit"], "522d00296ab014b0f4d128915b53851516f17f4d")
        self.assertEqual(binding["source_tree"], "eab2326ce33549eceeb5c10aa64eae33f148b0ac")
        self.assertEqual(binding["rounds_default"], 704)
        self.assertEqual((binding["rounds_div"], binding["rounds_mul"]), (694, 693))
        self.assertEqual((binding["fold_div"], binding["fold_mul"]), (54, 53))
        self.assertEqual((binding["flag_compare"], binding["chunk_compare"]), (22, 22))
        self.assertEqual(len(binding["width_schedule"]), 704)
        self.assertEqual(len(binding["width_repair"]), 100)
        self.assertEqual(binding["width_repair"], sorted(set(binding["width_repair"])))

    def test_duplicate_or_missing_declaration_fails(self):
        source = (CHALLENGE / "src/point_add/pingpong_div.rs").read_text()
        with self.assertRaisesRegex(ValueError, "ROUNDS_DEFAULT.*exactly once"):
            mod.extract_pingpong(source + "\nconst ROUNDS_DEFAULT: usize = 704;\n")
        with self.assertRaisesRegex(ValueError, "WIDTH_REPAIR.*exactly once"):
            mod.extract_pingpong(source.replace("const WIDTH_REPAIR", "const WIDTH_REPAIR_REMOVED", 1))

    def test_rescale_semantics_mutation_fails(self):
        source = (CHALLENGE / "src/point_add/pingpong_div.rs").read_text()
        mutant = source.replace('is_ok_and(|v| v == "0")', 'is_ok_and(|v| v == "1")', 1)
        with self.assertRaisesRegex(ValueError, "rescale default"):
            mod.extract_pingpong(mutant)


if __name__ == "__main__":
    unittest.main()
