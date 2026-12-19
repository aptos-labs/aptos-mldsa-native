#!/usr/bin/env python3
# Copyright (c) Aptos Foundation
# Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-mldsa-native/blob/main/LICENSE
"""Regenerates the trimmed ML-DSA-44 test vectors in tests/vectors/ from upstream files.

The upstream files are large (all parameter sets, all interfaces), so we vendor a filtered and
trimmed copy. Usage (commits are the ones the vendored files were generated from):

    ACVP=c719d09ba78c58c8a2083f0967c23fafb2e088bc
    WYCHEPROOF=c0cfeee0654850a5f407628a00381e6e685227cd
    mkdir -p /tmp/mldsa/acvp /tmp/mldsa/wycheproof
    for t in keyGen sigGen sigVer; do
      curl -sfL -o /tmp/mldsa/acvp/$t.json \
        https://raw.githubusercontent.com/usnistgov/ACVP-Server/$ACVP/gen-val/json-files/ML-DSA-$t-FIPS204/internalProjection.json
    done
    for f in mldsa_44_verify_test mldsa_44_sign_seed_test; do
      curl -sfL -o /tmp/mldsa/wycheproof/$f.json \
        https://raw.githubusercontent.com/C2SP/wycheproof/$WYCHEPROOF/testvectors_v1/$f.json
    done
    # Still-unmerged C2SP/wycheproof pull requests (see UNMERGED_PRS in wycheproof.py):
    for pr in 291:tob-scott-a/wycheproof/6785171fb7ca3cf114ea8edf16d6bcbc9b364560 \
              295:kureist/wycheproof/10e0604db665bdc12a8107970eadcceaea42c33a \
              296:RatioLabsEU/wycheproof/0a7fcf3c9dac71254afb3ba6aedef45a8fbbc466; do
      mkdir -p /tmp/mldsa/wycheproof-pr${pr%%:*}
      curl -sfL -o /tmp/mldsa/wycheproof-pr${pr%%:*}/mldsa_44_verify_test.json \
        https://raw.githubusercontent.com/${pr#*:}/testvectors_v1/mldsa_44_verify_test.json
    done
    python3 tests/vectors/trim/main.py /tmp/mldsa $ACVP $WYCHEPROOF

acvp.py and wycheproof.py trim the files of each upstream source; common.py reads and
writes them. Trimming rules (applied uniformly; see each output file's "source" object):
  * Only ML-DSA-44; only pure ML-DSA via the external interface (no HashML-DSA, no external-mu,
    no `*_internal` interface).
  * Inputs are kept verbatim. Outputs that the tests *recompute* (keyGen pk/sk from a seed;
    signatures, deterministic or randomized with the given rnd) are replaced by their SHA-256
    digest, which is an equally byte-exact check at a fraction of the size.
  * ACVP sigGen/sigVer: a subset of each group (all empty-context cases, which is the context
    Aptos uses, plus the shortest-message cases).
  * Wycheproof verify: every distinct case is kept; systematic sweeps of the same check are
    sampled (rejection-loop iteration counts 1..39, z infinity-norm violations at random
    indices, invalid c_tilde byte 0..31).
  * Wycheproof sign: the seed file only (Aptos private keys are 32-byte seeds, and the seed file
    also exercises key generation); external-mu-only cases are dropped. The `noseed` file
    (expanded private keys only) is not vendored.
  * Wycheproof unmerged: the ML-DSA-44 verify cases that the still-open pull requests in
    UNMERGED_PRS add on top of $WYCHEPROOF (cases already in that commit are dropped), all
    kept, each group annotated with the pull request and commit it comes from.
"""

import os
import sys

# Keep the sibling modules below from leaving a __pycache__ directory next to the vectors.
sys.dont_write_bytecode = True

from acvp import write_acvp  # noqa: E402
from wycheproof import write_wycheproof  # noqa: E402


def main():
    if len(sys.argv) != 4:
        sys.exit(__doc__)
    src, acvp_commit, wycheproof_commit = sys.argv[1:]
    vectors = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    write_acvp(src, acvp_commit, os.path.join(vectors, "acvp"))
    write_wycheproof(src, wycheproof_commit, os.path.join(vectors, "wycheproof"))


if __name__ == "__main__":
    main()
