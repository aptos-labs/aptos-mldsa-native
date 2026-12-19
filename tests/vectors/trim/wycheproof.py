# Copyright (c) Aptos Foundation
# Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-mldsa-native/blob/main/LICENSE
"""Trims the C2SP Wycheproof ML-DSA-44 files (verify, sign from seed) and the verify cases that
still-open C2SP/wycheproof pull requests add; used by main.py."""

import os
import re

from common import GENERATOR, dump, load, sha256_hex

ITERATIONS = re.compile(r"^signature that takes (\d+) iteration\(s\)$")
NORM = re.compile(r"^violate index \d+ in the (positive|negative) direction$")
C_TILDE = re.compile(r"^signature where the (\d+)-th byte of c_tilde is invalid$")

# ML-DSA-44 verify vectors from C2SP/wycheproof pull requests that were still open when these
# files were generated: (pull request number, fork, head commit). Apache-2.0, like Wycheproof.
UNMERGED_PRS = [
    (291, "tob-scott-a/wycheproof", "6785171fb7ca3cf114ea8edf16d6bcbc9b364560"),
    (295, "kureist/wycheproof", "10e0604db665bdc12a8107970eadcceaea42c33a"),
    (296, "RatioLabsEU/wycheproof", "0a7fcf3c9dac71254afb3ba6aedef45a8fbbc466"),
]


def write_wycheproof(src, commit, out):
    dump(os.path.join(out, "verify.json"), wycheproof_verify(src, commit))
    dump(
        os.path.join(out, "sign_seed.json"),
        wycheproof_sign_seed(src, commit),
    )
    dump(
        os.path.join(out, "verify_unmerged.json"),
        wycheproof_verify_unmerged(src, commit),
    )


def verify_case(t):
    """The kept fields of a verify test case."""
    out = {"tcId": t["tcId"], "comment": t["comment"], "flags": t["flags"]}
    out["msg"] = t["msg"]
    if "ctx" in t:
        out["ctx"] = t["ctx"]
    out["sig"] = t["sig"]
    out["result"] = t["result"]
    return out


def sweep_filter(all_tests):
    """A predicate keeping every distinct verify case and a sample of each systematic sweep."""
    iterations = [int(m.group(1)) for t in all_tests if (m := ITERATIONS.match(t["comment"]))]
    keep_iterations = {min(iterations), max(iterations)}
    norm_seen = {"positive": 0, "negative": 0}

    def keep(t):
        if m := ITERATIONS.match(t["comment"]):
            return int(m.group(1)) in keep_iterations
        if m := NORM.match(t["comment"]):
            norm_seen[m.group(1)] += 1
            return norm_seen[m.group(1)] <= 4
        if m := C_TILDE.match(t["comment"]):
            return int(m.group(1)) in {0, 1, 15, 31}
        return True

    return keep


def wycheproof_verify(src, commit):
    d = load(os.path.join(src, "wycheproof", "mldsa_44_verify_test.json"))
    keep = sweep_filter([t for g in d["testGroups"] for t in g["tests"]])
    groups = []
    for g in d["testGroups"]:
        tests = [verify_case(t) for t in g["tests"] if keep(t)]
        if tests:
            groups.append({"publicKey": g["publicKey"], "tests": tests})
    return {
        "source": {
            "repository": "https://github.com/C2SP/wycheproof",
            "commit": commit,
            "file": "testvectors_v1/mldsa_44_verify_test.json",
            "filter": "all distinct cases; sampled sweeps: 'signature that takes N iteration(s)' "
            "(min and max N), 'violate index i in the +/- direction' (first 4 per direction), "
            "'i-th byte of c_tilde is invalid' (i in {0, 1, 15, 31})",
            "trimming": "publicKeyDer, source and notes dropped",
            "numberOfTestsUpstream": d["numberOfTests"],
            "generator": GENERATOR,
        },
        "notes": {k: v["description"] for k, v in d["notes"].items()},
        "testGroups": groups,
    }


def wycheproof_sign_seed(src, commit):
    d = load(os.path.join(src, "wycheproof", "mldsa_44_sign_seed_test.json"))
    groups = []
    for g in d["testGroups"]:
        tests = []
        for t in g["tests"]:
            if "Internal" in t["flags"] or t.get("msg") is None:
                continue  # external-mu only: not expressible via the pure ML-DSA interface
            out = {"tcId": t["tcId"], "comment": t["comment"], "flags": t["flags"], "msg": t["msg"]}
            if "ctx" in t:
                out["ctx"] = t["ctx"]
            if "rnd" in t:
                out["rnd"] = t["rnd"]
            if t["sig"]:
                out["sig_sha256"] = sha256_hex(t["sig"])
            out["result"] = t["result"]
            tests.append(out)
        if not tests:
            continue
        group = {"privateSeed": g["privateSeed"]}
        if g.get("publicKey"):
            group["pk_sha256"] = sha256_hex(g["publicKey"])
        group["tests"] = tests
        groups.append(group)
    return {
        "source": {
            "repository": "https://github.com/C2SP/wycheproof",
            "commit": commit,
            "file": "testvectors_v1/mldsa_44_sign_seed_test.json",
            "filter": "all cases except external-mu-only ones (flag 'Internal')",
            "trimming": "publicKey and sig replaced by their SHA-256 (the tests recompute them "
            "from privateSeed); privateKeyPkcs8, source and notes dropped",
            "numberOfTestsUpstream": d["numberOfTests"],
            "generator": GENERATOR,
        },
        "testGroups": groups,
    }


def case_key(g, t):
    return (g["publicKey"], t.get("msg"), t.get("ctx"), t["sig"])


def wycheproof_verify_unmerged(src, base_commit):
    base = load(os.path.join(src, "wycheproof", "mldsa_44_verify_test.json"))
    known = {case_key(g, t) for g in base["testGroups"] for t in g["tests"]}
    notes = {}
    groups = []
    for pr, fork, commit in UNMERGED_PRS:
        d = load(os.path.join(src, f"wycheproof-pr{pr}", "mldsa_44_verify_test.json"))
        for g in d["testGroups"]:
            new = [t for t in g["tests"] if case_key(g, t) not in known]
            for t in new:
                for flag in t["flags"]:
                    notes[flag] = d["notes"][flag]["description"]
            if new:
                groups.append(unmerged_group(pr, fork, commit, g, [verify_case(t) for t in new]))
    return {
        "source": {
            "description": "ML-DSA-44 verify cases added by still-open C2SP/wycheproof pull "
            "requests (Apache-2.0), relative to the base commit; tcIds are the pull requests' "
            "own and may collide across groups",
            "baseRepository": "https://github.com/C2SP/wycheproof",
            "baseCommit": base_commit,
            "trimming": "publicKeyDer and the per-group type dropped; every new case kept",
            "generator": GENERATOR,
        },
        "notes": dict(sorted(notes.items())),
        "testGroups": groups,
    }


def unmerged_group(pr, fork, commit, g, tests):
    """A group of new cases from pull request `pr`, annotated with where it comes from."""
    return {
        "source": {
            "pullRequest": f"https://github.com/C2SP/wycheproof/pull/{pr}",
            "repository": f"https://github.com/{fork}",
            "commit": commit,
            "file": "testvectors_v1/mldsa_44_verify_test.json",
            "generator": g.get("source", {}).get("name"),
        },
        "publicKey": g["publicKey"],
        "tests": tests,
    }
