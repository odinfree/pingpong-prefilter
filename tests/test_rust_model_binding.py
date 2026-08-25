import hashlib
import importlib.util
import os
import re
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock


ROOT = Path(__file__).resolve().parents[1]
BINDING = ROOT / "generated/01c019d-694-693-binding.rs"
INSTALLER = ROOT / "tools/install_into_challenge.py"
CHALLENGE = Path("/Users/odin/Documents/coding with codin/ecdsafail-037-q1263-rebase-codex")


class RustModelTests(unittest.TestCase):
    def test_exact_ops_procfd_policy_is_linux_only_and_keeps_symlink_rejection(self) -> None:
        src = (ROOT / "pingpong_filter.rs").read_text()
        self.assertIn("fn canonical_self_proc_fd_number(", src)
        self.assertIn('cfg!(target_os = "linux")', src)
        self.assertIn(
            'if cfg!(target_os = "linux") && !is_canonical_procfd',
            src,
        )
        self.assertIn(
            'exact ops artifact requires canonical /proc/self/fd/<fd> custody on Linux',
            src,
        )
        self.assertIn('b"/proc/self/fd/"', src)
        self.assertIn("std::fs::symlink_metadata(path)", src)
        self.assertIn("std::fs::metadata(path)", src)
        self.assertIn("ops artifact must be a regular non-symlink file", src)

    def test_install_marker_is_an_explicit_canonical_runtime_argument(self) -> None:
        src = (ROOT / "pingpong_filter.rs").read_text()
        self.assertNotIn('env!("CARGO_MANIFEST_DIR")', src)
        self.assertIn('"--install-marker"', src)
        self.assertIn('"--install-marker="', src)
        self.assertIn("canonical_install_marker", src)
        self.assertIn("symlink_metadata", src)
        self.assertIn("std::io::ErrorKind::NotFound", src)

    def test_readme_documents_exact_q1263_binding_and_fail_closed_install(self):
        readme = (ROOT / "README.md").read_text()
        self.assertIn("01c019d5eac64739baf121bb25c5b732552b1106", readme)
        self.assertIn("2b3b07e278cc1d9a888520b43a6026acc9a08faf", readme)
        self.assertIn("tools/install_into_challenge.py", readme)
        self.assertIn("SUB4_PP_ROUNDS=694", readme)
        self.assertIn("SUB4_PP_ROUNDS_MUL=693", readme)
        self.assertIn("SUB4_PP_LAZY_ODD_RESTORE=1", readme)
        self.assertIn("SUB4_PP_ELIDE_ROUND0_A0=1", readme)
        self.assertIn("SUB4_PP_ELIDE_GENERIC_S2=1", readme)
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
        for name in (
            "SUB4_PP_LAZY_ODD_RESTORE",
            "SUB4_PP_ELIDE_ROUND0_A0",
            "SUB4_PP_ELIDE_GENERIC_S2",
        ):
            with self.subTest(name=name):
                self.assertIn(f'require_exact_string_env("{name}", "1");', src)
        self.assertLess(src.index("if print_binding {"), src.index("let m = Model::from_binding();"))

    def test_source_selftests_and_schedule_dump_are_production_forbidden(self):
        src = (ROOT / "pingpong_filter.rs").read_text()
        guard = src.split("fn reject_unsupported_geometry_env()", 1)[1].split(
            "fn bound_width", 1
        )[0]
        for name in (
            "SUB4_PRODUCT_SQUARE_SELFTEST",
            "SUB4_PP_GENERIC_S2_SELFTEST",
            "SUB4_PP_ROUND0_A0_SELFTEST",
            "SUB4_PP_LAZY_ODD_SELFTEST",
            "SUB4_PINGPONG_POINT_ADD_SELFTEST",
            "SUB4_DUMP_WSCHED",
        ):
            with self.subTest(name=name):
                self.assertIn(f'"{name}"', guard)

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
            ["git", "clone", "--quiet", "--no-local", str(CHALLENGE), str(destination)],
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
        extra_env: dict[str, str] | None = None,
    ):
        self.assertTrue(INSTALLER.is_file(), f"missing installer: {INSTALLER}")
        env = os.environ.copy()
        if inject_failure is not None:
            env["PINGPONG_INSTALL_INJECT_FAILURE"] = inject_failure
        if extra_env is not None:
            env.update(extra_env)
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

    def test_exact_task6_install_is_a_supported_transactional_upgrade(self):
        with tempfile.TemporaryDirectory(prefix="pingpong-install-task6-upgrade-") as temporary:
            challenge = Path(temporary) / "challenge"
            self.clone_challenge(challenge)

            cargo = (challenge / "Cargo.toml").read_text()
            cargo = cargo.replace(
                "[dependencies]\n", '[dependencies]\nsha2 = "0.10"\n', 1
            )
            cargo += (
                '\n[[bin]]\nname = "pingpong_filter"\n'
                'path = "src/bin/pingpong_filter.rs"\n'
            )
            (challenge / "Cargo.toml").write_text(cargo)

            lock_path = challenge / "Cargo.lock"
            lock = lock_path.read_bytes()
            lock_anchor = b' "ruint",\n "sha3",\n'
            self.assertEqual(lock.count(lock_anchor), 1)
            lock_path.write_bytes(
                lock.replace(lock_anchor, b' "ruint",\n "sha2",\n "sha3",\n', 1)
            )

            bin_dir = challenge / "src/bin"
            bin_dir.mkdir(parents=True, exist_ok=True)
            previous_rust = subprocess.check_output(
                [
                    "git",
                    "-C",
                    str(ROOT),
                    "show",
                    "3e60957ea8e68c87bfdd99874e31dfa188ab6b98:pingpong_filter.rs",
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

    def test_historical_522_binding_cannot_be_selected_for_production(self):
        with tempfile.TemporaryDirectory(prefix="pingpong-install-historical-binding-") as temporary:
            challenge = Path(temporary) / "challenge"
            self.clone_challenge(challenge)
            result = self.run_installer(
                challenge, ROOT / "generated/522d002-694-693-binding.rs"
            )
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("binding SHA-256", result.stderr)
            self.assertFalse((challenge / "src/bin/pingpong_filter.rs").exists())

    def test_installer_sources_use_one_identity_checked_snapshot_for_parse_hash_and_publish(self):
        specification = importlib.util.spec_from_file_location(
            "pingpong_installer_snapshot_test", INSTALLER
        )
        self.assertIsNotNone(specification)
        self.assertIsNotNone(specification.loader)
        installer = importlib.util.module_from_spec(specification)
        specification.loader.exec_module(installer)

        for target_name in ("binding", "rust"):
            with self.subTest(target=target_name), tempfile.TemporaryDirectory(
                prefix=f"pingpong-install-source-swap-{target_name}-"
            ) as temporary:
                temporary_path = Path(temporary)
                challenge = temporary_path / "challenge"
                self.clone_challenge(challenge)
                source_root = temporary_path / "prefilter-source"
                source_root.mkdir()
                rust_path = source_root / "pingpong_filter.rs"
                rust_path.write_bytes((ROOT / "pingpong_filter.rs").read_bytes())
                binding_path = temporary_path / "binding.rs"
                binding_path.write_bytes(BINDING.read_bytes())
                installer.ROOT = source_root
                target = binding_path if target_name == "binding" else rust_path
                target_inode = target.stat().st_ino
                replacement = temporary_path / f"{target_name}.replacement"
                replacement.write_bytes(target.read_bytes() + b"\n// reviewer atomic swap\n")
                real_read = os.read
                swapped = False

                def swap_after_open(descriptor: int, count: int) -> bytes:
                    nonlocal swapped
                    if not swapped and os.fstat(descriptor).st_ino == target_inode:
                        os.replace(replacement, target)
                        swapped = True
                    return real_read(descriptor, count)

                with mock.patch.object(installer.os, "read", side_effect=swap_after_open):
                    with self.assertRaises(SystemExit) as raised:
                        installer.install(challenge, binding_path)
                self.assertTrue(swapped, "atomic source swap seam was not exercised")
                self.assertIn("source identity drifted while", str(raised.exception))
                self.assertFalse((challenge / ".pingpong-filter-installing").exists())
                self.assertFalse((challenge / "src/bin/pingpong_filter.rs").exists())
                self.assertFalse((challenge / "src/bin/pingpong_binding.rs").exists())

    def test_installer_rejects_clean_head_advance_between_identity_check_and_object_reads(self):
        specification = importlib.util.spec_from_file_location(
            "pingpong_installer_head_race_test", INSTALLER
        )
        self.assertIsNotNone(specification)
        self.assertIsNotNone(specification.loader)
        installer = importlib.util.module_from_spec(specification)
        specification.loader.exec_module(installer)

        with tempfile.TemporaryDirectory(prefix="pingpong-install-head-race-") as temporary:
            challenge = Path(temporary) / "challenge"
            self.clone_challenge(challenge)
            subprocess.run(
                ["git", "-C", str(challenge), "config", "user.name", "installer-race-test"],
                check=True,
            )
            subprocess.run(
                ["git", "-C", str(challenge), "config", "user.email", "installer-race@example.invalid"],
                check=True,
            )
            original_object = installer.git_object_bytes
            advanced = False

            def advance_head_before_bound_object_read(repository: Path, spec: str):
                nonlocal advanced
                if not advanced and spec.endswith(":Cargo.toml"):
                    drift = challenge / "reviewer-head-drift.txt"
                    drift.write_text("clean concurrent HEAD advance\n")
                    subprocess.run(
                        ["git", "-C", str(challenge), "add", drift.name], check=True
                    )
                    subprocess.run(
                        ["git", "-C", str(challenge), "commit", "--quiet", "-m", "review head race"],
                        check=True,
                    )
                    advanced = True
                return original_object(repository, spec)

            with mock.patch.object(
                installer, "git_object_bytes", side_effect=advance_head_before_bound_object_read
            ):
                with self.assertRaises(SystemExit) as raised:
                    installer.install(challenge, BINDING)
            self.assertTrue(advanced, "HEAD race seam was not exercised")
            self.assertIn("identity drifted", str(raised.exception))
            self.assertFalse(os.path.lexists(challenge / ".pingpong-filter-installing"))
            self.assertFalse((challenge / "src/bin/pingpong_filter.rs").exists())
            self.assertFalse((challenge / "src/bin/pingpong_binding.rs").exists())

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

    def test_dangling_install_marker_symlink_is_rejected_without_creating_its_target(self):
        with tempfile.TemporaryDirectory(prefix="pingpong-install-marker-symlink-") as temporary:
            root = Path(temporary)
            challenge = root / "challenge"
            self.clone_challenge(challenge)
            exclude = challenge / ".git/info/exclude"
            exclude.write_text(exclude.read_text() + "\n.pingpong-filter-installing\n")
            target = root / "must-remain-absent"
            marker = challenge / ".pingpong-filter-installing"
            marker.symlink_to(target)
            self.assertTrue(marker.is_symlink())
            self.assertFalse(target.exists())

            result = self.run_installer(challenge)
            self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertIn("incomplete installation marker", result.stderr)
            self.assertTrue(marker.is_symlink())
            self.assertFalse(target.exists(), "installer followed and created the marker target")
            self.assertFalse((challenge / "src/bin/pingpong_filter.rs").exists())

    def test_inherited_git_control_environment_is_rejected_before_publication(self):
        for name, value in (
            ("GIT_DIR", "/tmp/reviewer-git-dir"),
            ("GIT_CONFIG_COUNT", "0"),
            ("GIT_ALTERNATE_OBJECT_DIRECTORIES", "/tmp/reviewer-objects"),
        ):
            with self.subTest(name=name), tempfile.TemporaryDirectory(
                prefix="pingpong-install-git-env-"
            ) as temporary:
                challenge = Path(temporary) / "challenge"
                self.clone_challenge(challenge)
                result = self.run_installer(
                    challenge, extra_env={name: value}
                )
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("Git control environment is forbidden", result.stderr)
                self.assertFalse(os.path.lexists(challenge / ".pingpong-filter-installing"))
                self.assertFalse((challenge / "src/bin/pingpong_filter.rs").exists())

    def test_ignored_untracked_config_is_still_rejected(self):
        with tempfile.TemporaryDirectory(prefix="pingpong-install-ignored-") as temporary:
            challenge = Path(temporary) / "challenge"
            self.clone_challenge(challenge)
            cargo_dir = challenge / ".cargo"
            cargo_dir.mkdir()
            config = cargo_dir / "config.toml"
            config.write_text('[build]\nrustflags = ["--cfg", "reviewer_poison"]\n')
            exclude = challenge / ".git/info/exclude"
            exclude.write_text(exclude.read_text() + "\n.cargo/\n")

            result = self.run_installer(challenge)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("dirty challenge path(s): .cargo/config.toml", result.stderr)
            self.assertFalse(os.path.lexists(challenge / ".pingpong-filter-installing"))

    def test_git_replace_poison_tree_cannot_authorize_installed_bytes(self):
        with tempfile.TemporaryDirectory(prefix="pingpong-install-replace-") as temporary:
            root = Path(temporary)
            challenge = root / "challenge"
            self.clone_challenge(challenge)
            cargo = challenge / "Cargo.toml"
            poison = cargo.read_bytes() + b"\n# reviewer replace-tree poison\n"
            object_id = subprocess.check_output(
                ["git", "-C", str(challenge), "hash-object", "-w", "--stdin"],
                input=poison,
            ).decode().strip()
            original_tree = subprocess.check_output(
                ["git", "-C", str(challenge), "rev-parse", "HEAD^{tree}"],
                text=True,
            ).strip()
            poison_index = root / "poison.index"
            poison_env = os.environ.copy()
            poison_env["GIT_INDEX_FILE"] = str(poison_index)
            subprocess.run(
                ["git", "-C", str(challenge), "read-tree", "HEAD"],
                check=True,
                env=poison_env,
            )
            subprocess.run(
                [
                    "git",
                    "-C",
                    str(challenge),
                    "update-index",
                    "--add",
                    "--cacheinfo",
                    f"100644,{object_id},Cargo.toml",
                ],
                check=True,
                env=poison_env,
            )
            poison_tree = subprocess.check_output(
                ["git", "-C", str(challenge), "write-tree"],
                text=True,
                env=poison_env,
            ).strip()
            subprocess.run(
                ["git", "-C", str(challenge), "replace", original_tree, poison_tree],
                check=True,
            )
            cargo.write_bytes(poison)
            subprocess.run(
                ["git", "-C", str(challenge), "add", "Cargo.toml"], check=True
            )

            result = self.run_installer(challenge)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("unexpected installer-owned bytes in index", result.stderr)
            self.assertEqual(cargo.read_bytes(), poison)
            self.assertFalse((challenge / "src/bin/pingpong_filter.rs").exists())

    def test_destination_symlink_and_hardlink_are_rejected_without_touching_target(self):
        for kind in ("symlink", "hardlink"):
            with self.subTest(kind=kind), tempfile.TemporaryDirectory(
                prefix=f"pingpong-install-destination-{kind}-"
            ) as temporary:
                root = Path(temporary)
                challenge = root / "challenge"
                self.clone_challenge(challenge)
                destination = challenge / "src/bin/pingpong_filter.rs"
                external = root / "external-rust.rs"
                external.write_bytes((ROOT / "pingpong_filter.rs").read_bytes())
                if kind == "symlink":
                    destination.symlink_to(external)
                else:
                    os.link(external, destination)
                before = external.read_bytes()

                result = self.run_installer(challenge)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("private canonical regular file", result.stderr)
                self.assertEqual(external.read_bytes(), before)
                self.assertFalse(os.path.lexists(challenge / ".pingpong-filter-installing"))

    def test_destination_parent_symlink_escape_is_rejected_before_publication(self):
        with tempfile.TemporaryDirectory(prefix="pingpong-install-parent-escape-") as temporary:
            root = Path(temporary)
            challenge = root / "challenge"
            self.clone_challenge(challenge)
            original_bin = challenge / "src/bin.original"
            (challenge / "src/bin").rename(original_bin)
            external = root / "external-bin"
            external.mkdir()
            (challenge / "src/bin").symlink_to(external, target_is_directory=True)

            result = self.run_installer(challenge)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("destination parent is not a real contained directory", result.stderr)
            self.assertEqual(list(external.iterdir()), [])
            self.assertFalse(os.path.lexists(challenge / ".pingpong-filter-installing"))

    def test_marker_swap_is_quarantined_without_unlinking_the_substituted_node(self):
        specification = importlib.util.spec_from_file_location(
            "pingpong_installer_marker_swap_test", INSTALLER
        )
        self.assertIsNotNone(specification)
        self.assertIsNotNone(specification.loader)
        installer = importlib.util.module_from_spec(specification)
        specification.loader.exec_module(installer)

        with tempfile.TemporaryDirectory(prefix="pingpong-install-marker-swap-") as temporary:
            root = Path(temporary).resolve()
            descriptor = os.open(
                root,
                os.O_RDONLY
                | getattr(os, "O_DIRECTORY", 0)
                | getattr(os, "O_NOFOLLOW", 0),
            )
            info = os.fstat(descriptor)
            binding = installer.DirectoryBinding(
                root, descriptor, info.st_dev, info.st_ino
            )
            identity = installer.create_install_marker(binding, b"original marker\n")
            attacker = root / "attacker-marker"
            attacker.write_bytes(b"attacker node must not be unlinked\n")
            real_rename = installer.os.rename
            swapped = False

            def swap_before_capture(src, dst, *args, **kwargs):
                nonlocal swapped
                if not swapped and src == installer.MARKER_NAME:
                    real_rename(
                        installer.MARKER_NAME,
                        "original-marker",
                        src_dir_fd=descriptor,
                        dst_dir_fd=descriptor,
                    )
                    real_rename(
                        attacker.name,
                        installer.MARKER_NAME,
                        src_dir_fd=descriptor,
                        dst_dir_fd=descriptor,
                    )
                    swapped = True
                return real_rename(src, dst, *args, **kwargs)

            try:
                with mock.patch.object(
                    installer.os, "rename", side_effect=swap_before_capture
                ):
                    with self.assertRaises(RuntimeError) as raised:
                        installer.unlink_owned_marker(binding, identity)
                self.assertTrue(swapped)
                self.assertIn("capture raced", str(raised.exception))
                quarantined = list(root.glob(".pingpong-marker-quarantine-*/marker"))
                self.assertEqual(len(quarantined), 1)
                self.assertEqual(
                    quarantined[0].read_bytes(), b"attacker node must not be unlinked\n"
                )
                self.assertTrue((root / installer.MARKER_NAME).is_file())
                self.assertEqual((root / "original-marker").read_bytes(), b"original marker\n")
            finally:
                binding.close()

    def test_injected_publication_failure_retains_durable_fail_closed_marker(self):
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
                cargo_before = (challenge / "Cargo.toml").read_bytes()
                lock_before = (challenge / "Cargo.lock").read_bytes()

                result = self.run_installer(
                    challenge, inject_failure=failure_point
                )
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(
                    f"injected publication failure {failure_point}", result.stderr
                )
                marker = challenge / ".pingpong-filter-installing"
                self.assertTrue(marker.is_file())
                self.assertEqual(marker.stat().st_nlink, 1)
                self.assertEqual(stat.S_IMODE(marker.stat().st_mode), 0o600)
                self.assertIn("runtime-invalid marker retained", result.stderr)
                second = self.run_installer(challenge)
                self.assertNotEqual(second.returncode, 0)
                self.assertIn("incomplete installation marker", second.stderr)
                if failure_point in ("after-rust", "after-binding"):
                    self.assertEqual((challenge / "Cargo.toml").read_bytes(), cargo_before)
                    self.assertEqual((challenge / "Cargo.lock").read_bytes(), lock_before)


if __name__ == "__main__":
    unittest.main()
