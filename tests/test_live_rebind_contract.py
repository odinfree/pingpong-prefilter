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
    "/Users/odin/Documents/coding with codin/ecdsafail-64f-q1263-rebase-codex"
)
LIVE_ARTIFACTS = Path(
    "/Users/odin/Documents/coding with codin/ecdsafail-q1263-artifacts-64f9aaa-20260825"
)

SOURCE_COMMIT = "7eae1860027d9cc8b311d08d95c2b8b7f9ea0f89"
SOURCE_TREE = "35f7f7dda756748daaebd2e0f0bcf2d81fc473d2"
SOURCE_PARENT = "64f9aaa510b338041bc15d54b32c97fc2f1f5442"
SOURCE_PARENT_TREE = "ee4501ca7700ca90227d0ccb0ea109f9f0a4d2e7"
BINDING_SHA256 = "641fa1c1692c6990b09e806c85924d16bba1d343d2bbeba091a5b2e2b910d922"
CANDIDATE_NONCE = 1_200_595_782_693
OPS_NAME = "candidate-tree-35f7f7d-nonce-1200595782693.ops.bin"
OPS_COUNT = 12_550_038
OPS_SIZE = 45_761_652
OPS_SHA256 = "fa85021cc75985dbec0516d62f4c73a75b3a1c56d0e4a0184cd96d1e0536dbc2"
ORIGINAL_MANIFEST_SHA256 = (
    "8022a3e0395847801d7e723807e378df46ae88af97427feb2782a899a1583f1e"
)
NEGATIVE_LOG_SHA256 = (
    "e664a630fea22b59d8edb8e689a3842d91dee68168a2cfcc23e87aa30e4af8ff"
)
ORIGINAL_SUMS_SHA256 = (
    "1a6ff470051f6e05b1b45e42ff031f7f370a395c6a01daeea69a061a08cffc1a"
)
COLLECTION_TRANSCRIPT_SHA256 = (
    "39b6cf2136af321b30569e780c17776531e99c5d08c3d56bf369f475d616030a"
)
ACTIVE_CUSTODY_MANIFEST_SHA256 = (
    "3cfaea9d9a7bd152a5ac15dcd55f63d0224ce0ac0c07008a85d194bfff438924"
)
ACTIVE_SUMS_SHA256 = (
    "b9ff207e69c08a4fe8f260f6062f255242315d270a3ba851bc6da1b76880fc57"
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
    "f10b365b3523cf5262a2f94b81f886f3fb82304ffb4b10bc1559b96f0a344b63"
)
LIVE_PARITY_SHA256 = (
    "80e55b3663529af8fb056eacb641c14a4df5bc249a029935e18bf5b17a41b80e"
)
LIVE_PARITY_MANIFEST_SHA256 = (
    "456056e4ab5462e2d72e39960f4be179ab680ab7cddc8cf3f6d5363b83b9f83e"
)
LIVE_P3_NONCES_SHA256 = (
    "558218012f4b52afd8a64be7f0c09aef6c85a64ee11ef1463685ce25558667df"
)
LIVE_RUST_FILTER_SHA256 = (
    "081577fd1aa4df8cba97998d115b30383337724d2b11794abb460c2851658c90"
)
LIVE_OPS_NAME = "candidate-tree-35f7f7d-nonce-1200595782693.ops.bin"
LIVE_CHECKPOINT_NAME = "exact-7eae186-35f7f7d-nonce-1200595782693.ppfsckp2"
LIVE_AUTHORITY_NAMESPACE = (
    "Q1263-candidate-7eae186-official-parent-64f9aaa-nonce-1200595782693"
)
LIVE_P4_PROTOCOL_DOMAIN = LIVE_AUTHORITY_NAMESPACE + "-P4-v1"
LIVE_P4_POSTRUN_DOMAIN = LIVE_AUTHORITY_NAMESPACE + "-P4-postrun-v1"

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

STALE_01C_HUNT_IDENTITIES = (
    "01c019d5eac64739baf121bb25c5b732552b1106",
    "2b3b07e278cc1d9a888520b43a6026acc9a08faf",
    "037b888f9e43a78b7ad3d31d9f4719b8ca161ae7",
    "a9d641f0ff19110a04aa2125434d0c778bdfbbde",
    "900613964630",
    "candidate-tree-2b3b07e-nonce-900613964630.ops.bin",
    "exact-01c019d-2b3b07e-nonce-900613964630.ppfsckp2",
    "3d4e466365dc4345e81bc45200ab862da9eaa308780d17e940532b381b1516a5",
    "9f297217bc96d89450230b6e09113280a3ae5b79ffa337c2036aff409fe615e7",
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
            "7eae186-694-693-nonces.txt",
            "7eae186-694-693-parity.tsv",
            "7eae186-694-693-parity.manifest.json",
            "7eae186-694-693-p3-nonces-256.txt",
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

    def test_hunt_wrapper_excludes_superseded_01c_authority(self) -> None:
        hunt = (ROOT / "hunt.sh").read_text("utf-8")
        for stale in STALE_01C_HUNT_IDENTITIES:
            with self.subTest(stale=stale):
                self.assertNotIn(stale, hunt)

    def test_hunt_wrapper_protocol_and_custody_authority_are_exact_live_q1263(self) -> None:
        hunt = (ROOT / "hunt.sh").read_text("utf-8")
        assignments = {}
        for line in hunt.splitlines():
            if "=" not in line or line.startswith((" ", "\t")):
                continue
            name, value = line.split("=", 1)
            if name.isidentifier():
                assignments[name] = value
        self.assertEqual(assignments.get("QUBITS"), "1263")
        self.assertEqual(assignments.get("CANDIDATE_NONCE"), str(CANDIDATE_NONCE))
        self.assertEqual(assignments.get("OPS_NAME"), LIVE_OPS_NAME)
        self.assertEqual(assignments.get("CHECKPOINT_NAME"), LIVE_CHECKPOINT_NAME)
        self.assertEqual(assignments.get("AUTHORITY_NAMESPACE"), LIVE_AUTHORITY_NAMESPACE)
        self.assertEqual(assignments.get("P4_PROTOCOL_DOMAIN"), LIVE_P4_PROTOCOL_DOMAIN)
        self.assertEqual(assignments.get("P4_POSTRUN_DOMAIN"), LIVE_P4_POSTRUN_DOMAIN)
        self.assertIn('[ "$(basename "$OPS_BIN")" = "$OPS_NAME" ]', hunt)
        self.assertIn('[ "$(basename "$CHECKPOINT")" = "$CHECKPOINT_NAME" ]', hunt)
        self.assertIn('"source_parent_commit": p["source_parent_commit"]', hunt)
        self.assertIn('"source_parent_tree": p["source_parent_tree"]', hunt)
        self.assertIn('"candidate_nonce": int(p["candidate_nonce"])', hunt)
        self.assertIn('"authority_namespace": p["authority_namespace"]', hunt)
        self.assertIn('"name": p["ops_name"]', hunt)
        self.assertIn('"name": p["checkpoint_name"]', hunt)
        self.assertIn('"qubits": 1263', hunt)

    def test_hunt_wrapper_excludes_stale_q1266_protocol_tokens(self) -> None:
        hunt = (ROOT / "hunt.sh").read_text("utf-8")
        for stale in ("MC-522", "Q1266", "q=1266", "1266"):
            with self.subTest(stale=stale):
                self.assertFalse(stale in hunt, f"active hunt contains stale protocol token {stale}")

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
        generated = ROOT / "generated/7eae186-694-693-binding.rs"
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
            LIVE_PARITY_MANIFEST_SHA256,
        )
        self.assertEqual(authority["custody"]["original_manifest"]["sha256"], ORIGINAL_MANIFEST_SHA256)
        self.assertEqual(authority["custody"]["live_negative_control_log"]["sha256"], NEGATIVE_LOG_SHA256)

    def test_live_negative_control_is_distinct_from_predeclared_parity_control(self) -> None:
        collector = load_module("live_collect_parity", ROOT / "tools/collect_parity_fixtures.py")
        self.assertEqual(collector.PREDECLARED_CONTROL_NONCE, 82_505_456_522_172)
        self.assertEqual(collector.LIVE_NEGATIVE_CONTROL_NONCE, CANDIDATE_NONCE)
        self.assertEqual(
            collector.LIVE_NEGATIVE_CONTROL_EVIDENCE,
            ("23", "14", "0", "908687.202"),
        )
        self.assertEqual(collector.LIVE_NEGATIVE_CONTROL_LOG_SHA256, NEGATIVE_LOG_SHA256)
        self.assertEqual(collector.ORIGINAL_CUSTODY_MANIFEST_SHA256, ORIGINAL_MANIFEST_SHA256)
        self.assertNotIn("cpu_classical != 22", (ROOT / "tools/collect_parity_fixtures.py").read_text())

        active_nonces = ROOT / "tests/fixtures/7eae186-694-693-nonces.txt"
        historical_nonces = ROOT / "tests/fixtures/5a610ec-694-693-nonces.txt"
        self.assertEqual(active_nonces.read_bytes(), historical_nonces.read_bytes())
        self.assertEqual(hashlib.sha256(active_nonces.read_bytes()).hexdigest(), PREDECLARED_NONCES_SHA256)
        self.assertNotIn(str(CANDIDATE_NONCE), active_nonces.read_text("ascii").splitlines())

        active_p3 = ROOT / "tests/fixtures/7eae186-694-693-p3-nonces-256.txt"
        historical_p3 = ROOT / "tests/fixtures/5a610ec-694-693-p3-nonces-256.txt"
        self.assertEqual(active_p3.read_bytes(), historical_p3.read_bytes())
        self.assertEqual(hashlib.sha256(active_p3.read_bytes()).hexdigest(), PREDECLARED_P3_SHA256)

    def test_additive_live_runner_custody_is_exact_and_non_circular(self) -> None:
        identities = {
            "MANIFEST.md": (6_866, ORIGINAL_MANIFEST_SHA256),
            "SHA256SUMS": (1_705, ORIGINAL_SUMS_SHA256),
            "official-parent-control-9024.log": (3_262, NEGATIVE_LOG_SHA256),
            "exact-7eae186-35f7f7d-nonce-1200595782693.ppfsckp2": (
                8_086,
                LIVE_CHECKPOINT_SHA256,
            ),
            "collection-transcript-7eae186-v1.json": (
                4_011,
                COLLECTION_TRANSCRIPT_SHA256,
            ),
            "MANIFEST.live-runner-7eae186.md": (
                5_726,
                ACTIVE_CUSTODY_MANIFEST_SHA256,
            ),
            "SHA256SUMS.live-runner-7eae186": (1_972, ACTIVE_SUMS_SHA256),
        }
        for name, (size, digest) in identities.items():
            path = LIVE_ARTIFACTS / name
            metadata = path.lstat()
            with self.subTest(name=name):
                self.assertFalse(path.is_symlink())
                self.assertTrue(path.is_file())
                self.assertEqual(metadata.st_nlink, 1)
                self.assertEqual(metadata.st_size, size)
                self.assertEqual(hashlib.sha256(path.read_bytes()).hexdigest(), digest)

        active_sums = LIVE_ARTIFACTS / "SHA256SUMS.live-runner-7eae186"
        self.assertNotIn(active_sums.name, active_sums.read_text("ascii"))
        for sums_name in ("SHA256SUMS", active_sums.name):
            checked = subprocess.run(
                ["/usr/bin/shasum", "-a", "256", "-c", sums_name],
                cwd=LIVE_ARTIFACTS,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                check=False,
            )
            self.assertEqual(checked.returncode, 0, checked.stdout + checked.stderr)

        sys.path.insert(0, str(ROOT / "tools"))
        try:
            sys.modules.pop("q1263_fd_runner", None)
            runner = __import__("q1263_fd_runner")
        finally:
            sys.path.pop(0)
        self.assertEqual(runner.CUSTODY_MANIFEST_NAME, "MANIFEST.live-runner-7eae186.md")
        self.assertEqual(runner.CUSTODY_MANIFEST_SIZE, 5_726)
        self.assertEqual(runner.CUSTODY_MANIFEST_SHA256, ACTIVE_CUSTODY_MANIFEST_SHA256)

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

    def test_active_authorities_reject_superseded_01c_context(self) -> None:
        active_paths = (
            ROOT / "README.md",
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
            for stale in STALE_01C_HUNT_IDENTITIES:
                with self.subTest(path=path.name, stale=stale):
                    self.assertNotIn(stale, text)

    def test_historical_manifest_cannot_be_relabelled_as_live_7eae_evidence(self) -> None:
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
