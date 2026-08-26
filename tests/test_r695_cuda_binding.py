import base64
import hashlib
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
GPU = ROOT / "gpu_filter"
HEADER = GPU / "r695_ppfs_checkpoint.hpp"
HOST_SOURCE = GPU / "r695_ppfs_checkpoint_host.cpp"
CUDA_SOURCE = GPU / "pingpong_filter.cu"
STATIC_HOST_SOURCE = ROOT / "tests" / "r695_cuda_static_host.cpp"
CPU_FIXED32 = ROOT / "tests" / "fixtures" / "r695_w1265_cpu_fixed32.txt"
CHECKPOINT_B64 = ROOT / "tests" / "fixtures" / "r695_w1265.ppfsckp2.b64"
BUILD_SOURCE = GPU / "build.sh"
PARITY_RUNNER = ROOT / "tests" / "run_r695_sm89_fixed32_parity.sh"

EXPECTED_CHECKPOINT_SHA256 = (
    "8e7d46e51bd99e6555edffab89553902f1e12c03173e96cfe300df898de65607"
)
EXPECTED_OPS_SHA256 = (
    "580e4aab1d9ea6361e412ad432bc0a719d7655114b621f0d419ebd6acd154a8f"
)
EXPECTED_CPU_FIXED32_SHA256 = (
    "3020a188d8f2b18d040bc322f065a01d24bd6678ffbd6d6d9743305a7cf72fa9"
)
EXPECTED_CHECKPOINT_B64_SHA256 = (
    "9a0190eb89396ea5fffe4662a1b2ac2548000551526c4a0d71e1debc86417e59"
)


class R695CudaSourceContractTests(unittest.TestCase):
    def test_shared_host_parser_sources_exist(self) -> None:
        self.assertTrue(HEADER.is_file(), "missing shared authenticated PPFSCKP2 parser header")
        self.assertTrue(HOST_SOURCE.is_file(), "missing host parser/KAT executable source")

    def test_cuda_source_consumes_authenticated_geometry_and_disables_phase(self) -> None:
        source = CUDA_SOURCE.read_text()
        self.assertIn('#include "r695_ppfs_checkpoint.hpp"', source)
        self.assertIn('b"PPFSCKP2"'.replace('b"', '"'), source)
        self.assertNotIn("PPFSCKP1", source)
        self.assertIn("--ops-sha256", source)
        self.assertIn("phase=disabled", source)
        self.assertIn("PF_PHASE", source)
        self.assertIn("c_fold_div", source)
        self.assertIn("c_fold_mul", source)
        self.assertIn("c_endpoint_div_m", source)
        self.assertIn("c_endpoint_mul_m", source)
        self.assertIn("c_round1_m", source)
        self.assertIn("fused_round1_forward", source)
        self.assertIn("fused_round1_reverse", source)
        self.assertIn("coord_add_circuit", source)
        self.assertIn("coord_sub_circuit", source)
        self.assertIn("coord_rsub_circuit", source)
        self.assertIn("checkpoint.meta.wid_div", source)
        self.assertIn("checkpoint.meta.wid_mul", source)
        self.assertIn('std::strstr(prop.name, "RTX 4090")', source)
        self.assertIn("prop.major != 8", source)
        self.assertIn("prop.minor != 9", source)
        self.assertIn("prop.multiProcessorCount != 128", source)
        self.assertIn("device_guard=pass", source)
        self.assertNotIn("allow-mismatch", source)
        self.assertNotIn("value_width(int round)", source)

    def test_sm89_runner_requires_native_sass_and_device_selftest(self) -> None:
        build = BUILD_SOURCE.read_text()
        runner = PARITY_RUNNER.read_text()
        self.assertIn("-gencode arch=compute_89,code=sm_89", build)
        self.assertNotIn("-arch=$ARCH", build)
        self.assertIn("--list-elf", runner)
        self.assertIn("--list-ptx", runner)
        self.assertIn("--dump-sass", runner)
        self.assertIn("ELF_ARCHES", runner)
        self.assertIn("SASS_ARCHES", runner)
        self.assertIn("--selftest", runner)
        self.assertIn("device_guard=pass", runner)
        self.assertIn("nvidia-smi", runner)


class R695CudaBindingTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        if not HEADER.is_file():
            raise AssertionError("shared authenticated PPFSCKP2 parser header not implemented")
        if not HOST_SOURCE.is_file():
            raise AssertionError("host parser/KAT executable source not implemented")
        cls.build_dir = tempfile.TemporaryDirectory(prefix="r695-cuda-host-")
        cls.host_binary = Path(cls.build_dir.name) / "r695_ppfs_checkpoint_host"
        cls.static_host_binary = Path(cls.build_dir.name) / "r695_cuda_static_host"
        external_checkpoint = os.environ.get("R695_PPFSCKP2")
        if external_checkpoint:
            cls.checkpoint = Path(external_checkpoint)
            if not cls.checkpoint.is_file():
                raise AssertionError(f"configured sealed checkpoint is missing: {cls.checkpoint}")
        else:
            encoded = CHECKPOINT_B64.read_bytes()
            if hashlib.sha256(encoded).hexdigest() != EXPECTED_CHECKPOINT_B64_SHA256:
                raise AssertionError("committed checkpoint base64 hash mismatch")
            try:
                decoded = base64.b64decode(b"".join(encoded.split()), validate=True)
            except ValueError as error:
                raise AssertionError("committed checkpoint base64 is invalid") from error
            if hashlib.sha256(decoded).hexdigest() != EXPECTED_CHECKPOINT_SHA256:
                raise AssertionError("decoded committed checkpoint hash mismatch")
            cls.checkpoint = Path(cls.build_dir.name) / "r695_w1265.ppfsckp2"
            cls.checkpoint.write_bytes(decoded)
        compiler = shutil.which("c++")
        if compiler is None:
            raise AssertionError("host C++ compiler is required")
        build = subprocess.run(
            [
                compiler,
                "-std=c++17",
                "-O2",
                "-Wall",
                "-Wextra",
                "-Werror",
                "-I",
                str(GPU),
                str(HOST_SOURCE),
                "-o",
                str(cls.host_binary),
            ],
            cwd=ROOT,
            text=True,
            capture_output=True,
        )
        if build.returncode != 0:
            raise AssertionError(
                f"host parser build failed\nstdout:\n{build.stdout}\nstderr:\n{build.stderr}"
            )
        static_build = subprocess.run(
            [
                compiler,
                "-std=c++17",
                "-O2",
                "-Wall",
                "-Wextra",
                "-Werror",
                "-I",
                str(GPU),
                str(STATIC_HOST_SOURCE),
                "-o",
                str(cls.static_host_binary),
            ],
            cwd=ROOT,
            text=True,
            capture_output=True,
        )
        if static_build.returncode != 0:
            raise AssertionError(
                "static CUDA model build failed\n"
                f"stdout:\n{static_build.stdout}\nstderr:\n{static_build.stderr}"
            )

    @classmethod
    def tearDownClass(cls) -> None:
        if hasattr(cls, "build_dir"):
            cls.build_dir.cleanup()

    def run_host(self, *args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [str(self.host_binary), *args],
            cwd=ROOT,
            text=True,
            capture_output=True,
        )

    def test_host_known_answer_vectors(self) -> None:
        result = self.run_host("--selftest")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(
            "sha256_empty=e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            result.stdout,
        )
        self.assertIn(
            "sha256_abc=ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
            result.stdout,
        )
        self.assertIn("binding_ops=12733855", result.stdout)
        self.assertIn("binding_folds=54/53", result.stdout)
        self.assertIn("binding_phase=disabled", result.stdout)

    def test_real_seal_is_authenticated_and_emits_known_vectors(self) -> None:
        result = self.run_host(
            "--checkpoint",
            str(self.checkpoint),
            "--ops",
            "12733855",
            "--ops-sha256",
            EXPECTED_OPS_SHA256,
            "--known-vector",
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        for line in [
            "checkpoint=authenticated",
            f"checkpoint_sha256={EXPECTED_CHECKPOINT_SHA256}",
            f"ops_sha256={EXPECTED_OPS_SHA256}",
            "source_commit=56e6535a4f7c09c5316cceef58e9d2b226022d27",
            "rounds=695/694",
            "folds=54/53",
            "width_lengths=695/694",
            "width_sha256=5fc4fbc546ec18b955810a28d019050d727f7cbba27b7e417883690fb7507747",
            "state0=e02384f8b577020c",
            "residual_len=97",
            "tail_nonce=11024017180859",
            "phase=disabled",
        ]:
            self.assertIn(line, result.stdout)

    def test_static_device_model_matches_restored_cpu_known_vector(self) -> None:
        result = subprocess.run(
            [str(self.static_host_binary), str(self.checkpoint)],
            cwd=ROOT,
            text=True,
            capture_output=True,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(
            "known_gx=406a41bbcc40bdfae8f5a3e0f60c6b64c8dd98b696ddff49be27a69a7028aaa1",
            result.stdout,
        )
        self.assertIn(
            "known_gy=c31643d3e1ac4ce65f1353230ff8f7d4e2f0dfd6aafcbd042b842c82c89be82f",
            result.stdout,
        )
        self.assertIn("binding_phase=disabled", result.stdout)

    def test_static_device_model_fixed32_matches_sealed_cpu_fixture(self) -> None:
        result = subprocess.run(
            [str(self.static_host_binary), str(self.checkpoint), "--fixed32"],
            cwd=ROOT,
            text=True,
            capture_output=True,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, CPU_FIXED32.read_text())

    def test_fixed32_cpu_canary_is_sealed_and_contiguous(self) -> None:
        payload = CPU_FIXED32.read_bytes()
        self.assertEqual(hashlib.sha256(payload).hexdigest(), EXPECTED_CPU_FIXED32_SHA256)
        rows = CPU_FIXED32.read_text().splitlines()
        self.assertEqual(len(rows), 32)
        parsed = [(int(row.split()[0]), int(row.split()[1])) for row in rows]
        self.assertEqual([nonce for nonce, _ in parsed], list(range(11024017180859, 11024017180891)))
        self.assertEqual(parsed[0], (11024017180859, 22))
        self.assertEqual(parsed[-1], (11024017180890, 17))

    def test_checkpoint_corruption_and_operator_mismatch_fail_closed(self) -> None:
        original = self.checkpoint.read_bytes()
        with tempfile.TemporaryDirectory(prefix="r695-ppfs-negative-") as td:
            corrupt = Path(td) / "corrupt.ppfsckp2"
            changed = bytearray(original)
            changed[512] ^= 1
            corrupt.write_bytes(changed)
            result = self.run_host(
                "--checkpoint",
                str(corrupt),
                "--ops",
                "12733855",
                "--ops-sha256",
                EXPECTED_OPS_SHA256,
            )
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("checkpoint SHA-256 mismatch", result.stderr)

            truncated = Path(td) / "truncated.ppfsckp2"
            truncated.write_bytes(original[:-1])
            result = self.run_host(
                "--checkpoint",
                str(truncated),
                "--ops",
                "12733855",
                "--ops-sha256",
                EXPECTED_OPS_SHA256,
            )
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("checkpoint size mismatch", result.stderr)

        wrong_ops = self.run_host(
            "--checkpoint",
            str(self.checkpoint),
            "--ops",
            "12733854",
            "--ops-sha256",
            EXPECTED_OPS_SHA256,
        )
        self.assertNotEqual(wrong_ops.returncode, 0)
        self.assertIn("operator ops count mismatch", wrong_ops.stderr)

        wrong_hash = self.run_host(
            "--checkpoint",
            str(self.checkpoint),
            "--ops",
            "12733855",
            "--ops-sha256",
            "0" * 64,
        )
        self.assertNotEqual(wrong_hash.returncode, 0)
        self.assertIn("operator ops SHA-256 mismatch", wrong_hash.stderr)

if __name__ == "__main__":
    unittest.main()
