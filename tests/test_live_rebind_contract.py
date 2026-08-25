import hashlib
import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
LIVE_SOURCE = Path(
    "/Users/odin/Documents/coding with codin/ecdsafail-037-q1263-rebase-codex"
)
LIVE_ARTIFACTS = Path(
    "/Users/odin/Documents/coding with codin/ecdsafail-q1263-artifacts-037b888-20260825"
)

SOURCE_COMMIT = "01c019d5eac64739baf121bb25c5b732552b1106"
SOURCE_TREE = "2b3b07e278cc1d9a888520b43a6026acc9a08faf"
SOURCE_PARENT = "037b888f9e43a78b7ad3d31d9f4719b8ca161ae7"
SOURCE_PARENT_TREE = "a9d641f0ff19110a04aa2125434d0c778bdfbbde"
BINDING_SHA256 = "fe347482467f03b6fc4cfea041926b4c71ee23ab0aa434c4cfb3bcbfb05c428e"
CANDIDATE_NONCE = 900_613_964_630
OPS_NAME = "candidate-tree-2b3b07e-nonce-900613964630.ops.bin"
OPS_COUNT = 12_550_038
OPS_SIZE = 45_761_654
OPS_SHA256 = "3d4e466365dc4345e81bc45200ab862da9eaa308780d17e940532b381b1516a5"
ORIGINAL_MANIFEST_SHA256 = (
    "baf956e50e445c39a206675d295ef3866dd828dd399d05854f8236a247b874b8"
)
NEGATIVE_LOG_SHA256 = (
    "aa864521d64fd8ccb825fb55f24d95d9bc740269e1dee650ad5c602e31fea16d"
)
PREDECLARED_NONCES_SHA256 = (
    "cbc0eaa39a4369482483d03b1bf1a8db0f2b6453aa2eeccc2c839ba428253eee"
)
PREDECLARED_P3_SHA256 = (
    "558218012f4b52afd8a64be7f0c09aef6c85a64ee11ef1463685ce25558667df"
)
HISTORICAL_SOURCE_COMMIT = "5a610ec0fc1025d06faa3117333d2dc8248a6a5d"
HISTORICAL_SOURCE_TREE = "40f31e2c31f04e480042dcf1ed3f705d3fe262a3"
HISTORICAL_OPS_SHA256 = (
    "961049d362033b9d7168ce9d87de96f07e0aa675b68780aaf5a0fddd4421502d"
)
HISTORICAL_BINDING_SHA256 = (
    "a2b78ba0f097c97ec6604efbce433df3a1fff14e22581f021927b8c8fe0e82f1"
)
HISTORICAL_CHECKPOINT_SHA256 = (
    "7fb030d5a1b3eeea02a31cf8dcee63ed31f8cffeebc3aa31f987c5dd0fafd056"
)
HISTORICAL_MANIFEST_SHA256 = (
    "7790e782457c413f45bed770db2cde36c8f9c4095a2f5777cf39833fecfde423"
)
LIVE_CHECKPOINT_SHA256 = (
    "9f297217bc96d89450230b6e09113280a3ae5b79ffa337c2036aff409fe615e7"
)
LIVE_PARITY_SHA256 = (
    "80e55b3663529af8fb056eacb641c14a4df5bc249a029935e18bf5b17a41b80e"
)
LIVE_PARITY_MANIFEST_SHA256 = (
    "d402adab34e7b689b538d185478811b6d0f9367920bea3054ec2e5293f15061e"
)
LIVE_P3_NONCES_SHA256 = (
    "558218012f4b52afd8a64be7f0c09aef6c85a64ee11ef1463685ce25558667df"
)
LIVE_RUST_FILTER_SHA256 = (
    "21ba315bb1ed39541a10008ecdd1b7d8878110342159e8b4186f46ed30d56bae"
)

STALE_Q1266_HUNT_IDENTITIES = (
    "522d00296ab014b0f4d128915b53851516f17f4d",
    "eab2326ce33549eceeb5c10aa64eae33f148b0ac",
    "82c6e68ef58a3420cda948da9c4125bfb2fadd757221d4d4299ad087cc2e3c12",
    "a4995dc4be4b7b314853d379941141b3b5753110412c07e8a2bc5d097d218ed1",
    "d8a7179adefae378ce27cfdd1355078378b5457e720c481764309934ac07d22e",
    "30b28bccbb50a31f1e71e1db2b285d7659caa11d27ab16682bcb9ec36c516df4",
    "4a23c7a5d63104e6ec68cc8fdef3bc56394e292ad6f019f454c371d162d15415",
    "8b07ee70d9af9b16fe8ba443f35ed3b1500d1acb96c71aeaf0ff1d01881c9ad8",
    "522d002-694-693",
    "45725252",
    "12553305",
)


def load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise AssertionError(f"cannot load {path}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class LiveRebindContractTests(unittest.TestCase):
    def test_hunt_wrapper_uses_exact_live_authority(self) -> None:
        hunt = (ROOT / "hunt.sh").read_text("utf-8")
        assignments = {}
        for line in hunt.splitlines():
            if "=" not in line or line.startswith((" ", "\t")):
                continue
            name, value = line.split("=", 1)
            if name.isidentifier():
                assignments[name] = value
        self.assertEqual(assignments["SOURCE_COMMIT"], SOURCE_COMMIT)
        self.assertEqual(assignments["SOURCE_TREE"], SOURCE_TREE)
        self.assertEqual(assignments["SOURCE_PARENT_COMMIT"], SOURCE_PARENT)
        self.assertEqual(assignments["SOURCE_PARENT_TREE"], SOURCE_PARENT_TREE)
        self.assertEqual(assignments["BINDING_SHA256"], BINDING_SHA256)
        self.assertEqual(assignments["OPS_SHA256"], OPS_SHA256)
        self.assertEqual(assignments["OPS_SIZE"], str(OPS_SIZE))
        self.assertEqual(assignments["OPS_COUNT"], str(OPS_COUNT))
        self.assertEqual(assignments["CHECKPOINT_SHA256"], LIVE_CHECKPOINT_SHA256)
        self.assertEqual(assignments["CHECKPOINT_SIZE"], "8086")
        self.assertEqual(assignments["NONCES_SHA256"], PREDECLARED_NONCES_SHA256)
        self.assertEqual(assignments["PARITY_SHA256"], LIVE_PARITY_SHA256)
        self.assertEqual(assignments["MANIFEST_SHA256"], LIVE_PARITY_MANIFEST_SHA256)
        self.assertEqual(assignments["P3_NONCES_SHA256"], LIVE_P3_NONCES_SHA256)
        self.assertEqual(assignments["RUST_FILTER_SHA256"], LIVE_RUST_FILTER_SHA256)
        for name in (
            "01c019d-694-693-nonces.txt",
            "01c019d-694-693-parity.tsv",
            "01c019d-694-693-parity.manifest.json",
            "01c019d-694-693-p3-nonces-256.txt",
        ):
            with self.subTest(fixture=name):
                self.assertIn(name, hunt)
        self.assertIn('HEAD_PARENT_COMMIT=$(git_exact -C "$REPO" rev-parse \'HEAD^\')', hunt)
        self.assertIn('HEAD_PARENT_TREE=$(git_exact -C "$REPO" rev-parse \'HEAD^^{tree}\')', hunt)
        self.assertIn('[ "$HEAD_PARENT_COMMIT" = "$SOURCE_PARENT_COMMIT" ]', hunt)
        self.assertIn('[ "$HEAD_PARENT_TREE" = "$SOURCE_PARENT_TREE" ]', hunt)

    def test_hunt_wrapper_excludes_stale_q1266_authority(self) -> None:
        hunt = (ROOT / "hunt.sh").read_text("utf-8")
        for stale in STALE_Q1266_HUNT_IDENTITIES:
            with self.subTest(stale=stale):
                self.assertNotIn(stale, hunt)

    def test_source_binding_ignores_tree_object_replace_refs(self) -> None:
        extractor = load_module(
            "live_extract_source_binding_replace_gate",
            ROOT / "tools/extract_source_binding.py",
        )
        with tempfile.TemporaryDirectory(prefix="q1263-binding-replace-") as temporary:
            clone = Path(temporary) / "challenge"
            subprocess.run(
                ["/usr/bin/git", "clone", "--quiet", str(LIVE_SOURCE), str(clone)],
                check=True,
            )
            subprocess.run(
                ["/usr/bin/git", "-C", str(clone), "checkout", "--quiet", "--detach", SOURCE_COMMIT],
                check=True,
            )
            route = clone / "src/point_add/mod.rs"
            canonical_route = subprocess.check_output(
                [
                    "/usr/bin/git",
                    "-C",
                    str(clone),
                    "--no-replace-objects",
                    "show",
                    f"{SOURCE_COMMIT}:src/point_add/mod.rs",
                ],
                text=True,
            )
            route.write_text(canonical_route + "\n// replace-ref poison\n", encoding="utf-8")
            subprocess.run(
                ["/usr/bin/git", "-C", str(clone), "add", "src/point_add/mod.rs"],
                check=True,
            )
            replacement_tree = subprocess.check_output(
                ["/usr/bin/git", "-C", str(clone), "write-tree"],
                text=True,
            ).strip()
            subprocess.run(
                ["/usr/bin/git", "-C", str(clone), "replace", SOURCE_TREE, replacement_tree],
                check=True,
            )
            ambient_git_environment = dict(os.environ)
            ambient_git_environment.pop("GIT_NO_REPLACE_OBJECTS", None)
            self.assertNotEqual(
                subprocess.check_output(
                    ["/usr/bin/git", "-C", str(clone), "show", f"{SOURCE_COMMIT}:src/point_add/mod.rs"],
                    text=True,
                    env=ambient_git_environment,
                ),
                canonical_route,
            )
            self.assertEqual(
                extractor.git_blob(clone, SOURCE_COMMIT, "src/point_add/mod.rs"),
                canonical_route,
            )
            self.assertEqual(
                extractor.extract_binding(clone, 694, 693),
                extractor.extract_binding(LIVE_SOURCE, 694, 693),
            )

    def test_live_source_binding_and_candidate_artifact_are_exact(self) -> None:
        extractor = load_module("live_extract_source_binding", ROOT / "tools/extract_source_binding.py")
        self.assertEqual(extractor.EXPECTED_SOURCE_COMMIT, SOURCE_COMMIT)
        self.assertEqual(extractor.EXPECTED_SOURCE_TREE, SOURCE_TREE)
        binding = extractor.extract_binding(LIVE_SOURCE, 694, 693)
        self.assertEqual(binding["source_commit"], SOURCE_COMMIT)
        self.assertEqual(binding["source_tree"], SOURCE_TREE)
        generated = ROOT / "generated/01c019d-694-693-binding.rs"
        self.assertEqual(generated.read_text(), extractor.render(binding))
        self.assertEqual(hashlib.sha256(generated.read_bytes()).hexdigest(), BINDING_SHA256)

        runner_path = ROOT / "tools/q1263_fd_runner.py"
        sys.path.insert(0, str(runner_path.parent))
        try:
            sys.modules.pop("q1263_fd_runner", None)
            runner = __import__("q1263_fd_runner")
        finally:
            sys.path.pop(0)
        self.assertEqual((runner.SOURCE_COMMIT, runner.SOURCE_TREE), (SOURCE_COMMIT, SOURCE_TREE))
        self.assertEqual(
            (runner.SOURCE_PARENT_COMMIT, runner.SOURCE_PARENT_TREE),
            (SOURCE_PARENT, SOURCE_PARENT_TREE),
        )
        self.assertEqual(runner.CANDIDATE_NONCE, CANDIDATE_NONCE)
        self.assertEqual(runner.OPS_NAME, OPS_NAME)
        self.assertEqual((runner.OPS_COUNT, runner.OPS_SIZE, runner.OPS_SHA256),
                         (OPS_COUNT, OPS_SIZE, OPS_SHA256))
        authority = runner.bound_authority_document()
        self.assertEqual(authority["source"]["parent_commit"], SOURCE_PARENT)
        self.assertEqual(authority["source"]["parent_tree"], SOURCE_PARENT_TREE)
        self.assertEqual(authority["source"]["candidate_nonce"], str(CANDIDATE_NONCE))
        self.assertEqual(
            authority["fixtures"]["control_manifest"]["sha256"],
            "d402adab34e7b689b538d185478811b6d0f9367920bea3054ec2e5293f15061e",
        )
        self.assertEqual(authority["custody"]["original_manifest"]["sha256"], ORIGINAL_MANIFEST_SHA256)
        self.assertEqual(authority["custody"]["live_negative_control_log"]["sha256"], NEGATIVE_LOG_SHA256)

    def test_live_negative_control_is_distinct_from_predeclared_parity_control(self) -> None:
        collector = load_module("live_collect_parity", ROOT / "tools/collect_parity_fixtures.py")
        self.assertEqual(collector.PREDECLARED_CONTROL_NONCE, 82_505_456_522_172)
        self.assertEqual(collector.LIVE_NEGATIVE_CONTROL_NONCE, CANDIDATE_NONCE)
        self.assertEqual(
            collector.LIVE_NEGATIVE_CONTROL_EVIDENCE,
            ("22", "12", "0", "908692.676"),
        )
        self.assertEqual(collector.LIVE_NEGATIVE_CONTROL_LOG_SHA256, NEGATIVE_LOG_SHA256)
        self.assertEqual(collector.ORIGINAL_CUSTODY_MANIFEST_SHA256, ORIGINAL_MANIFEST_SHA256)

        active_nonces = ROOT / "tests/fixtures/01c019d-694-693-nonces.txt"
        historical_nonces = ROOT / "tests/fixtures/5a610ec-694-693-nonces.txt"
        self.assertEqual(active_nonces.read_bytes(), historical_nonces.read_bytes())
        self.assertEqual(hashlib.sha256(active_nonces.read_bytes()).hexdigest(), PREDECLARED_NONCES_SHA256)
        self.assertNotIn(str(CANDIDATE_NONCE), active_nonces.read_text("ascii").splitlines())

        active_p3 = ROOT / "tests/fixtures/01c019d-694-693-p3-nonces-256.txt"
        historical_p3 = ROOT / "tests/fixtures/5a610ec-694-693-p3-nonces-256.txt"
        self.assertEqual(active_p3.read_bytes(), historical_p3.read_bytes())
        self.assertEqual(hashlib.sha256(active_p3.read_bytes()).hexdigest(), PREDECLARED_P3_SHA256)

    def test_active_authorities_reject_historical_source_and_artifact_hashes(self) -> None:
        active_paths = (
            ROOT / "tools/extract_source_binding.py",
            ROOT / "tools/collect_parity_fixtures.py",
            ROOT / "tools/install_into_challenge.py",
            ROOT / "tools/q1263_fd_runner.py",
            ROOT / "pingpong_filter.rs",
            ROOT / "gpu_filter/pingpong_filter.cu",
            ROOT / "hunt.sh",
        )
        for path in active_paths:
            text = path.read_text()
            with self.subTest(path=path.name, authority="source_commit"):
                self.assertNotIn(HISTORICAL_SOURCE_COMMIT, text)
            with self.subTest(path=path.name, authority="source_tree"):
                self.assertNotIn(HISTORICAL_SOURCE_TREE, text)
            with self.subTest(path=path.name, authority="ops"):
                self.assertNotIn(HISTORICAL_OPS_SHA256, text)
            with self.subTest(path=path.name, authority="binding"):
                self.assertNotIn(HISTORICAL_BINDING_SHA256, text)
            with self.subTest(path=path.name, authority="checkpoint"):
                self.assertNotIn(HISTORICAL_CHECKPOINT_SHA256, text)
            with self.subTest(path=path.name, authority="parity_manifest"):
                self.assertNotIn(HISTORICAL_MANIFEST_SHA256, text)

    def test_historical_manifest_cannot_be_relabelled_as_live_01c_evidence(self) -> None:
        collector = load_module("live_manifest_context_gate", ROOT / "tools/collect_parity_fixtures.py")
        historical_tsv = ROOT / "tests/fixtures/5a610ec-694-693-parity.tsv"
        historical_manifest = ROOT / "tests/fixtures/5a610ec-694-693-parity.manifest.json"
        self.assertEqual(
            hashlib.sha256(historical_tsv.read_bytes()).hexdigest(),
            "80e55b3663529af8fb056eacb641c14a4df5bc249a029935e18bf5b17a41b80e",
        )
        relabelled = json.loads(historical_manifest.read_text("ascii"))
        relabelled.update(
            schema=collector.PARITY_SCHEMA,
            source_commit=SOURCE_COMMIT,
            source_tree=SOURCE_TREE,
            source_parent_commit=SOURCE_PARENT,
            source_parent_tree=SOURCE_PARENT_TREE,
        )
        relabelled_bytes = (
            json.dumps(relabelled, sort_keys=True, indent=2) + "\n"
        ).encode("ascii")
        with self.assertRaisesRegex(RuntimeError, "ops_bin identity"):
            collector.verify_pair_bytes(
                historical_tsv.read_bytes(),
                relabelled_bytes,
            )

    def test_provider_and_submission_gates_remain_hard_closed(self) -> None:
        runner = (ROOT / "tools/q1263_fd_runner.py").read_text()
        hunt = (ROOT / "hunt.sh").read_text()
        self.assertIn('"submit": "CLOSED"', runner)
        self.assertIn("HARD_NACK_PHASE_CLOSED", runner)
        self.assertIn("PROVIDER_ADMISSION_STATUS=HARD_NACK_PROVIDER", hunt)
        self.assertNotIn("PROVIDER_ADMISSION_STATUS=ADMIT", hunt)


if __name__ == "__main__":
    unittest.main()
