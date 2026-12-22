# aptos-mldsa-native

ML-DSA-44 ([FIPS 204](https://csrc.nist.gov/pubs/fips/204/final)) key generation, signing and
verification for Rust, built from a vendored, unmodified copy of
[mldsa-native](https://github.com/pq-code-package/mldsa-native) v2.1.0 compiled as portable C.

This crate is the low-level backend of `aptos_crypto::ml_dsa_44` in
[aptos-core](https://github.com/aptos-labs/aptos-core), which depends on it as a git dependency
pinned to a commit of this repository. Higher-level types (keys, encodings, zeroization of secrets
held by Rust) live there, not here.

About the name: "mldsa-native" is the upstream project's name
([pq-code-package/mldsa-native](https://github.com/pq-code-package/mldsa-native), where "native"
means a C implementation); it is unrelated to Move native functions. The layering is like `blst`
(C library plus Rust bindings) versus `blstrs` (higher-level types on top): this crate is the
former, `aptos_crypto::ml_dsa_44` the latter.

## What it builds

- **ML-DSA-44 only** (NIST security category 2). No other parameter set is compiled.
- **Portable C only.** None of mldsa-native's native (assembly/intrinsics) backends, and no
  runtime CPU-feature detection, so every machine runs the same code. The native backend sources
  are not even vendored.
- **No heap allocation.** All temporaries are on the stack, so verification cannot fail for
  environmental reasons. Peak stack use is about 30 KB for `verify`, 55 KB for `sign` and 30 KB
  for `keypair_from_seed`; Rust's default 2 MiB thread stack is plenty.
- **No RNG in C.** Only mldsa-native's deterministic entry points are compiled: the key-generation
  seed and the signing randomness `rnd` come from the caller.
- **Namespaced symbols.** Every symbol the static library exports is prefixed with
  `APTOS_MLDSA44_`, so it cannot clash with another copy of mldsa-native (e.g. the one inside
  AWS-LC) in the same binary; mldsa-native's internal functions have internal linkage. The Rust
  side calls three of them: `APTOS_MLDSA44_keypair_internal`, `APTOS_MLDSA44_signature_internal`
  and `APTOS_MLDSA44_verify`.

`tests/static_library.rs` inspects the compiled library with `nm` and fails if it references any
allocator or RNG symbol, or exports anything outside the `APTOS_MLDSA44_` namespace.

## API

```rust
pub fn keypair_from_seed(
    seed: &[u8; SEED_BYTES],           // 32-byte seed ξ
    pk: &mut [u8; PUBLIC_KEY_BYTES],   // 1312 bytes
    sk: &mut [u8; SECRET_KEY_BYTES],   // 2560 bytes (expanded secret key)
) -> Result<(), Error>;

pub fn sign(
    sig: &mut [u8; SIGNATURE_BYTES],   // 2420 bytes
    msg: &[u8],
    ctx: &[u8],                        // at most 255 bytes
    rnd: &[u8; RND_BYTES],             // fresh random bytes, or all zeros for deterministic
    sk: &[u8; SECRET_KEY_BYTES],
) -> Result<(), Error>;

pub fn verify(
    sig: &[u8; SIGNATURE_BYTES],
    msg: &[u8],
    ctx: &[u8],
    pk: &[u8; PUBLIC_KEY_BYTES],
) -> Result<(), Error>;
```

- `keypair_from_seed` is FIPS 204 `ML-DSA.KeyGen_internal(ξ)`: deterministic in the seed.
- `sign` and `verify` are pure ML-DSA-44 (`ML-DSA.Sign` / `ML-DSA.Verify`) with a context string.
  The empty context is the default FIPS 204 context.
- Fixed-size inputs and outputs are Rust arrays, so the C code only ever sees buffers of the sizes
  it expects. A context longer than 255 bytes is rejected in Rust with `Error::ContextTooLong`,
  before calling into C.

### Result of `verify`

Every public key and signature of the right length is accepted as input; all structural checks
(hint encoding, `‖z‖∞` bound, challenge) are part of verification. The mldsa-native return code
maps to:

| mldsa-native return code             | `verify` result                 |
| ------------------------------------ | ------------------------------- |
| `0`                                  | `Ok(())`                        |
| `-6` (`MLD_ERR_INVALID_SIGNATURE`)   | `Err(Error::InvalidSignature)`  |
| anything else                        | `Err(Error::Unexpected(rc))`    |

**Every `Err` is a rejection.** With this crate's configuration, `-6` is the only nonzero code
`verify` can return: `MLD_ERR_OUT_OF_MEMORY` needs a custom allocator, which the configuration
rejects at compile time, and `MLD_ERR_INVALID_ARG` needs a context longer than 255 bytes, which
`verify` rejects before calling into C. `Error::Unexpected` is kept distinct only so that tests
can tell an impossible code apart from a genuine rejection.

`keypair_from_seed` and `sign` return `Ok(())` on `0` and `Err(Error::Unexpected(rc))` otherwise;
the only nonzero code reachable for `sign` is `MLD_ERR_SIGN_ATTEMPTS_EXHAUSTED`, with probability
below 2^-256.

## Build configuration

Only 64-bit targets are supported because `sign` and `verify` do not enforce the message size
bound in mldsa-native's proofs (`SIZE_MAX >> 12` bytes, just under 1 MiB on 32-bit targets).

- `src/aptos_mldsa44.c` is the only C translation unit. It selects our configuration, includes
  upstream's single compilation unit `mldsa_native.c`, and checks at compile time that the vendored
  sizes and error codes are the ones `src/lib.rs` hard-codes, and the function signatures the
  ones `src/ffi.rs` declares.
- `src/aptos_mldsa_native_config.h`, together with `src/aptos_mldsa_native_config_guards.h`
  which it includes, is the whole mldsa-native configuration. It **refuses externally-set
  options**: the parameter set, namespace and API qualifier may only be set in the former, and
  every other option that would change which code runs or what the API can return (native
  backends, custom FIPS 202, custom allocator, custom RNG/zeroize/memcpy, PCT, signing hooks,
  `MLDSA_DEBUG`, ...) triggers an `#error` in the latter if defined, so none of them can be
  injected through `CFLAGS`. The one test-only exception is `MLD_CONFIG_CT_TESTING_ENABLED`,
  allowed only with `APTOS_MLDSA_CT_TESTING`.
- `build.rs` adds include paths and generic compiler flags (`-std=c99`, warnings, and
  `-fstack-clash-protection` on non-Apple Unix targets) and forwards the test-only
  `aptos_mldsa_ct_testing` cfg to C. It compiles no assembly.

Building needs a C compiler (via the [`cc`](https://crates.io/crates/cc) crate). The tests also
need `nm` (or `llvm-nm`).

```sh
cargo test
cargo test --release
```

## Tests

Besides the unit tests in `src/unit_tests/` and the checks of the compiled library
(`tests/static_library.rs`) and of the vendored sources (`tests/vendored_sources.rs`), `cargo test`
runs the following suites against this crate's public API:

- **Known-answer tests**: key generation, signing and verification must reproduce, byte for
  byte, the ML-DSA-44 vectors of
  - [NIST ACVP](https://github.com/usnistgov/ACVP-Server) (`tests/acvp.rs`): key generation from
    a seed, deterministic and randomized signing, verification, with and without a context string;
  - [Wycheproof](https://github.com/C2SP/wycheproof) (`tests/wycheproof.rs`): malformed hint
    encodings, out-of-range `z`, wrong lengths, contexts longer than 255 bytes, key generation
    and signing from a seed, including the ML-DSA-44 cases of Wycheproof pull requests that were
    still open when the files were generated.
- **Malicious-input tests**:
  - forged hints (`tests/forged_hints.rs`): signatures with `z = 0` forged for public keys with
    `t1 = 0`, whose hint section can be chosen byte by byte, must be accepted exactly when FIPS
    204's `HintBitUnpack` accepts the encoding (exactly ω hints, ω+1 hints, unsorted or duplicate
    indices, non-zero padding, bad counts, random hint sections);
  - mutations (`tests/mutations.rs`): mutated honest signatures (bit flips, out-of-range `z`,
    hint-section tweaks) must be rejected;
  - degenerate inputs (`tests/degenerate.rs`): degenerate keys and signatures must be rejected.

Helpers shared by these suites are in `tests/common/`. Every rejection must be
`Error::InvalidSignature` (or `Error::ContextTooLong` for a context longer than 255 bytes), never
`Error::Unexpected`.

The vectors in `tests/vectors/` are trimmed copies of the upstream files: ML-DSA-44 and pure
ML-DSA only, with outputs that the tests recompute stored as SHA-256 digests. Each file's `source`
block records the upstream repository, commit and file, and how the file was filtered and
trimmed. `tests/vectors/trim/main.py` regenerates them (with `acvp.py`, `wycheproof.py` and
`common.py` next to it); see its docstring.

### Constant-time testing

On x86_64 Linux, CI runs release builds under Valgrind Memcheck with aptos-core's compiler
and flags (Clang, `-march=x86-64-v3`). The test marks the seed and signing randomness as secret
and checks the exercised key generation and signing paths for secret-dependent branches and
memory accesses. A negative control deliberately branches on a secret to check detection.

Verification uses only public inputs. The test verifies each signature for correctness.
The Valgrind check does not cover other targets.

## Benchmarks

`benches/ml_dsa_44.rs` uses [Criterion](https://crates.io/crates/criterion) to measure, through
the public API, key generation from a seed (what loading a private key costs, since callers store
only the seed), and randomized signing and verification of a 32-byte message with the empty context:

```sh
cargo bench
cargo bench -- --measurement-time 10   # Criterion options go after `--`
```

Results are written to `target/criterion/` (with an HTML report if gnuplot is installed).

## Vendored sources

`mldsa-native/` is an exact copy of a subset of upstream tag `v2.1.0` (commit
`c9999d77599a9f0f0281ad745ad59a83f177b22c`): `LICENSE` and the portable C implementation under
`mldsa/`, without `mldsa/README.md`, the assembly bundle `mldsa/mldsa_native_asm.S`, and the
native backends (`mldsa/src/native/`, `mldsa/src/fips202/native/`). No vendored file is modified;
all of our configuration lives in `src/` and `build.rs`.

`PROVENANCE` records the tag, the commit and the SHA-256 of every vendored file. `cargo test`
checks it offline (`tests/vendored_sources.rs`). To check the vendored tree against upstream:

```sh
git clone --depth 1 --branch v2.1.0 https://github.com/pq-code-package/mldsa-native /tmp/mldsa-native
./revendor.sh --check /tmp/mldsa-native v2.1.0
```

CI runs this check on every push and pull request.

To move to a new upstream tag, clone it and run `./revendor.sh /tmp/mldsa-native <tag>`, which
replaces `mldsa-native/` and `PROVENANCE`. Then update `MLDSA_NATIVE_TAG` and
`MLDSA_NATIVE_COMMIT` in `src/lib.rs`, re-check the configuration options and the error codes
`verify` can return (see the comments in `src/aptos_mldsa_native_config.h`,
`src/aptos_mldsa_native_config_guards.h` and `src/lib.rs`), and re-run the tests.

## Security

See [SECURITY.md](SECURITY.md) for how to report a vulnerability.

## Licensing

- Files under `mldsa-native/` are copied unmodified from
  [mldsa-native](https://github.com/pq-code-package/mldsa-native). They are copyright The
  mldsa-native project authors (and others, as listed in `mldsa-native/LICENSE` and in each
  file's header), and are available under Apache-2.0 OR ISC OR MIT; see
  [`mldsa-native/LICENSE`](mldsa-native/LICENSE).
- The test vectors `tests/vectors/*/*.json` are trimmed from third-party files. Each file's
  `source` block records the upstream repository and commit it was generated from, and how it
  was filtered and trimmed:
  - `acvp/*.json` come from NIST's [ACVP-Server](https://github.com/usnistgov/ACVP-Server), a
    work of the US government.
  - `wycheproof/*.json` come from [C2SP Wycheproof](https://github.com/C2SP/wycheproof) (copyright
    The Wycheproof Authors, Apache-2.0); the cases in `wycheproof/verify_unmerged.json` come from
    pull requests to it. A copy of that license is in
    [`tests/vectors/wycheproof/LICENSE`](tests/vectors/wycheproof/LICENSE).
- Everything else in this repository, including the tests and the `tests/vectors/trim/*.py`
  scripts, is copyright Aptos Foundation and is licensed under the Innovation-Enabling Source
  Code License in [`LICENSE`](LICENSE).

The crate's license expression in `Cargo.toml` is therefore
`LicenseRef-Aptos AND (Apache-2.0 OR ISC OR MIT)`. The test vectors are only read by the tests;
they are not compiled into the library.
