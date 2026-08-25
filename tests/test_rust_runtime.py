import os
import subprocess
import tempfile
import unittest
from pathlib import Path


DEFAULT_BINARY = Path(
    "/Users/odin/Documents/coding with codin/ecdsafail-522-profile-codex/target/release/pingpong_filter"
)
BINARY = Path(os.environ.get("PINGPONG_FILTER_BIN", DEFAULT_BINARY))
INSTALL_MARKER = Path(
    os.environ.get(
        "PINGPONG_FILTER_INSTALL_MARKER",
        str(BINARY.parents[2] / ".pingpong-filter-installing"),
    )
)
class RuntimeBindingTests(unittest.TestCase):
    def run_probe(self, overrides=None, *, include_rounds=True, marker=INSTALL_MARKER):
        env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "RUST_BACKTRACE": "0",
        }
        if include_rounds:
            env.update(
                SUB4_PP_ROUNDS="694",
                SUB4_PP_ROUNDS_MUL="693",
                SUB4_PP_LAZY_ODD_RESTORE="1",
                SUB4_PP_ELIDE_ROUND0_A0="1",
                SUB4_PP_ELIDE_GENERIC_S2="1",
            )
        if overrides:
            env.update(overrides)
        return subprocess.run(
            [str(BINARY), "--install-marker", str(marker), "--check-runtime-binding"],
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )

    def test_exact_runtime_binding_is_accepted_without_building(self):
        self.assertTrue(BINARY.is_file(), f"missing runtime binary: {BINARY}")
        result = self.run_probe()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, "runtime_binding=ok\n")

    def assert_refused(self, overrides, expected):
        result = self.run_probe(overrides)
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertIn(expected, result.stderr)
        self.assertEqual(result.stdout, "")

    def test_candidate_rounds_are_required(self):
        missing_div = self.run_probe(include_rounds=False)
        self.assertNotEqual(missing_div.returncode, 0)
        self.assertIn("SUB4_PP_ROUNDS must be set to 694", missing_div.stderr)

        missing_mul = self.run_probe(
            {"SUB4_PP_ROUNDS": "694"}, include_rounds=False
        )
        self.assertNotEqual(missing_mul.returncode, 0)
        self.assertIn("SUB4_PP_ROUNDS_MUL must be set to 693", missing_mul.stderr)

        exact_rounds = {
            "SUB4_PP_ROUNDS": "694",
            "SUB4_PP_ROUNDS_MUL": "693",
        }
        for name in (
            "SUB4_PP_LAZY_ODD_RESTORE",
            "SUB4_PP_ELIDE_ROUND0_A0",
            "SUB4_PP_ELIDE_GENERIC_S2",
        ):
            with self.subTest(missing=name):
                exact = dict(exact_rounds)
                for required in (
                    "SUB4_PP_LAZY_ODD_RESTORE",
                    "SUB4_PP_ELIDE_ROUND0_A0",
                    "SUB4_PP_ELIDE_GENERIC_S2",
                ):
                    if required != name:
                        exact[required] = "1"
                missing = self.run_probe(exact, include_rounds=False)
                self.assertNotEqual(missing.returncode, 0)
                self.assertIn(f"{name} must be set to 1", missing.stderr)

    def test_exact_source_numeric_defaults_are_enforced(self):
        exact = {
            "SUB4_PP_R1": "335",
            "SUB4_PP_R1_MUL": "315",
            "SUB4_PP_R2": "645",
            "SUB4_PP_PEAK": "1267",
            "SUB4_PP_WALK_PEAK": "1267",
            "SUB4_PP_REPLAY_CHUNK": "96",
            "SUB4_PP_REPLAY_CHUNK_COMPARE": "22",
            "SUB4_PP_REPLAY_FOLD_WINDOW": "54",
            "SUB4_PP_REPLAY_FOLD_WINDOW_MUL": "53",
            "SUB4_PP_ENDPOINT_FOLD_WINDOW": "26",
            "SUB4_PP_REPLAY_FLAG_COMPARE": "22",
        }
        accepted = self.run_probe(exact)
        self.assertEqual(accepted.returncode, 0, accepted.stderr)
        for name, value in exact.items():
            wrong = str(int(value) + 1)
            with self.subTest(name=name, wrong=wrong):
                self.assert_refused({name: wrong}, f"{name} disagrees with generated binding")

    def test_exact_source_boolean_defaults_are_enforced(self):
        exact = {
            "SUB4_PINGPONG_LOW56_FOLD": "1",
            "SUB4_PP_SIGNED_FRAME": "0",
            "SUB4_PP_FUSE_ROUND1": "1",
            "SUB4_PP_ROUND0_SPARSE_FWD": "1",
            "SUB4_PP_LAZY_ODD_RESTORE": "1",
            "SUB4_PP_ELIDE_ROUND0_A0": "1",
            "SUB4_PP_ELIDE_GENERIC_S2": "1",
        }
        accepted = self.run_probe(exact)
        self.assertEqual(accepted.returncode, 0, accepted.stderr)
        for name, wrong in {
            "SUB4_PINGPONG_LOW56_FOLD": "0",
            "SUB4_PP_SIGNED_FRAME": "1",
            "SUB4_PP_FUSE_ROUND1": "0",
            "SUB4_PP_ROUND0_SPARSE_FWD": "0",
            "SUB4_PP_LAZY_ODD_RESTORE": "0",
            "SUB4_PP_ELIDE_ROUND0_A0": "0",
            "SUB4_PP_ELIDE_GENERIC_S2": "0",
        }.items():
            with self.subTest(name=name):
                self.assert_refused({name: wrong}, f"{name} disagrees with generated binding")

    def test_all_source_route_overrides_are_rejected(self):
        forbidden = (
            "SUB4_PP_SCHED_LINEAR",
            "SUB4_PP_WSCHED_FILE",
            "SUB4_PP_SCHED_BIAS",
            "SUB4_PP_WIDTH_RESCALE",
            "SUB4_PP_WIDTH_REPAIR",
            "SUB4_PP_WALK_TOP_SKIP",
            "SUB4_PP_NO_WALK_SPLIT",
            "SUB4_PP_LEGACY_LADDER",
            "SUB4_PP_NO_INTERLEAVE",
            "SUB4_PP_LEGACY_CHUNK_ORDER",
            "SUB4_PP_LOAN_ONE",
            "SUB4_PP_SIGNED_REPAIR",
            "SUB4_PINGPONG_SEPARATE_LIFT",
            "SUB4_PINGPONG_SEPARATE_ENDPOINT",
            "SUB4_PINGPONG_SPLIT_ROUND0",
            "SUB4_PINGPONG_UNFUSED_INVERSE",
            "SUB4_PINGPONG_GENERIC_WALK",
            "SUB4_PINGPONG_KEEP_ODD_LIFT",
            "SUB4_PRODUCT_SQUARE_SELFTEST",
            "SUB4_PP_GENERIC_S2_SELFTEST",
            "SUB4_PP_ROUND0_A0_SELFTEST",
            "SUB4_PP_LAZY_ODD_SELFTEST",
            "SUB4_PINGPONG_POINT_ADD_SELFTEST",
            "SUB4_DUMP_WSCHED",
            "SUB4_PINGPONG_TAIL_NONCE",
            "SUB4_LEGACY_POINT_ADD",
        )
        for name in forbidden:
            with self.subTest(name=name):
                self.assert_refused(
                    {name: "1"}, f"{name} is outside the exact source binding"
                )

    def test_print_binding_remains_environment_independent(self):
        result = subprocess.run(
            [str(BINARY), "--install-marker", str(INSTALL_MARKER), "--print-binding"],
            env={"PATH": os.environ.get("PATH", "/usr/bin:/bin")},
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("source_commit=01c019d5eac64739baf121bb25c5b732552b1106", result.stdout)
        self.assertIn("candidate_nonce=900613964630", result.stdout)

    def test_incomplete_install_marker_invalidates_the_runtime(self):
        with tempfile.TemporaryDirectory(
            prefix="pingpong-runtime-marker-"
        ) as temporary:
            marker = Path(temporary).resolve() / ".pingpong-filter-installing"
            marker.write_text("runtime marker test\n")
            result = self.run_probe(marker=marker)
            self.assertNotEqual(result.returncode, 0, result.stdout)
            self.assertIn("incomplete pingpong filter installation", result.stderr)
            self.assertTrue(marker.is_file())

    def test_dangling_install_marker_symlink_invalidates_the_runtime(self):
        with tempfile.TemporaryDirectory(
            prefix="pingpong-runtime-dangling-marker-"
        ) as temporary:
            directory = Path(temporary).resolve()
            marker = directory / ".pingpong-filter-installing"
            target = directory / "missing-target"
            marker.symlink_to(target)
            result = self.run_probe(marker=marker)
            self.assertNotEqual(result.returncode, 0, result.stdout)
            self.assertIn("incomplete pingpong filter installation", result.stderr)
            self.assertTrue(marker.is_symlink())
            self.assertFalse(target.exists())


if __name__ == "__main__":
    unittest.main()
