# R695/W1265 fixed-32 classical canary

`r695_w1265_cpu_fixed32.txt` is stdout from the restored exact CPU filter over
nonce `11024017180859..11024017180890` (32 consecutive nonces). Its SHA-256 is:

```text
3020a188d8f2b18d040bc322f065a01d24bd6678ffbd6d6d9743305a7cf72fa9
```

Binding used on 2026-08-26:

- CPU binary SHA-256: `ee4a71dbdea6c5d308216482e97705b8e839db7e0dbed3f3ba6c8b0564c3a507`
- op artifact SHA-256: `580e4aab1d9ea6361e412ad432bc0a719d7655114b621f0d419ebd6acd154a8f`
- authenticated PPFSCKP2 SHA-256: `8e7d46e51bd99e6555edffab89553902f1e12c03173e96cfe300df898de65607`
- committed PPFSCKP2 base64 SHA-256: `9a0190eb89396ea5fffe4662a1b2ac2548000551526c4a0d71e1debc86417e59`
- source commit/tree: `56e6535a4f7c09c5316cceef58e9d2b226022d27` / `8acf4d0bbbf4d0158533f935a48fbf8fc579a17d`
- geometry: rounds `695/694`, peak/walk `1267/1265`, folds `54/53`, third/fourth passengers enabled, input-aware constprop enabled, cascade disabled

The CPU command rebuilt and authenticated the artifact before emitting the 32
counts. Constprop diagnostics went to stderr; the fixture contains stdout only.

```sh
env -i PATH=/usr/bin:/bin \
  SUB4_PP_ROUNDS=695 SUB4_PP_ROUNDS_MUL=694 \
  SUB4_PP_PEAK=1267 SUB4_PP_WALK_PEAK=1265 \
  SUB4_PP_THIRD_PASSENGER=1 SUB4_PP_FOURTH_PASSENGER=1 \
  SUB4_PINGPONG_INPUT_AWARE_CONSTPROP=1 TLM_CASCADE_DISABLE=1 \
  ./target/release/pingpong_filter \
  --ops-bin "$SEALED_OPS_BIN" \
  --from 11024017180859 --to 11024017180890 --jobs 16
```

`SEALED_OPS_BIN` must resolve to the artifact whose SHA-256 is listed above;
the original machine-local path is intentionally not part of the fixture.

Device parity is a separate gate. Run `tests/run_r695_sm89_fixed32_parity.sh`
on an RTX 4090 CUDA host; it reconstructs and authenticates the committed seal,
requires SASS-only SM89 code and the exact device shape, runs the device
self-test, and diffs the exact GPU output against these counts.
