# Copyright (c) Aptos Foundation
# Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-mldsa-native/blob/main/LICENSE
"""Trims the NIST ACVP-Server ML-DSA files (keyGen, sigGen, sigVer); used by main.py."""

import os

from common import GENERATOR, dump, load, sha256_hex


def write_acvp(src, commit, out):
    dump(os.path.join(out, "keygen.json"), acvp_keygen(src, commit))
    dump(os.path.join(out, "siggen.json"), acvp_siggen(src, commit))
    dump(os.path.join(out, "sigver.json"), acvp_sigver(src, commit))


def acvp_source(commit, mode, filt, trimming):
    return {
        "repository": "https://github.com/usnistgov/ACVP-Server",
        "commit": commit,
        "file": f"gen-val/json-files/ML-DSA-{mode}-FIPS204/internalProjection.json",
        "filter": filt,
        "trimming": trimming,
        "generator": GENERATOR,
    }


def is_pure_external_44(g):
    return (
        g["parameterSet"] == "ML-DSA-44"
        and g["signatureInterface"] == "external"
        and g["preHash"] == "pure"
        and not g["externalMu"]
    )


def acvp_keygen(src, commit):
    d = load(os.path.join(src, "acvp", "keyGen.json"))
    tests = []
    for g in d["testGroups"]:
        if g["parameterSet"] != "ML-DSA-44":
            continue
        for t in g["tests"]:
            tests.append(
                {
                    "tcId": t["tcId"],
                    "seed": t["seed"].lower(),
                    "pk_sha256": sha256_hex(t["pk"]),
                    "sk_sha256": sha256_hex(t["sk"]),
                }
            )
    return {
        "source": acvp_source(
            commit,
            "keyGen",
            "parameterSet == ML-DSA-44 (all test cases)",
            "pk (1,312 bytes) and expanded sk (2,560 bytes) replaced by their SHA-256",
        ),
        "tests": tests,
    }


def pick_subset(tests, n_shortest):
    """All empty-context tests, plus the `n_shortest` shortest-message tests with a context."""
    empty = [t for t in tests if t["context"] == ""]
    others = sorted(
        (t for t in tests if t["context"] != ""), key=lambda t: (len(t["message"]), t["tcId"])
    )
    return sorted(empty + others[:n_shortest], key=lambda t: t["tcId"])


def acvp_siggen(src, commit):
    d = load(os.path.join(src, "acvp", "sigGen.json"))
    tests = []
    for g in d["testGroups"]:
        if not is_pure_external_44(g):
            continue
        for t in pick_subset(g["tests"], 3):
            out = {
                "tgId": g["tgId"],
                "tcId": t["tcId"],
                "deterministic": g["deterministic"],
                "message": t["message"].lower(),
                "context": t["context"].lower(),
            }
            if not g["deterministic"]:
                out["rnd"] = t["rnd"].lower()
            out["sk"] = t["sk"].lower()
            out["pk"] = t["pk"].lower()
            out["signature_sha256"] = sha256_hex(t["signature"])
            tests.append(out)
    return {
        "source": acvp_source(
            commit,
            "sigGen",
            "parameterSet == ML-DSA-44, signatureInterface == external, preHash == pure, "
            "externalMu == false; per group: every empty-context case plus the 3 "
            "shortest-message cases",
            "signature replaced by its SHA-256 (the tests recompute it); sk is the expanded "
            "2,560-byte FIPS 204 skEncode",
        ),
        "tests": tests,
    }


def acvp_sigver(src, commit):
    d = load(os.path.join(src, "acvp", "sigVer.json"))
    tests = []
    for g in d["testGroups"]:
        if not is_pure_external_44(g):
            continue
        chosen = {t["tcId"]: t for t in g["tests"] if t["context"] == ""}
        by_reason = {}
        for t in sorted(g["tests"], key=lambda t: (len(t["message"]), t["tcId"])):
            by_reason.setdefault(t["reason"], t)
        for t in by_reason.values():
            chosen[t["tcId"]] = t
        for tc_id in sorted(chosen):
            t = chosen[tc_id]
            tests.append(
                {
                    "tgId": g["tgId"],
                    "tcId": t["tcId"],
                    "testPassed": t["testPassed"],
                    "reason": t["reason"],
                    "pk": t["pk"].lower(),
                    "message": t["message"].lower(),
                    "context": t["context"].lower(),
                    "signature": t["signature"].lower(),
                }
            )
    return {
        "source": acvp_source(
            commit,
            "sigVer",
            "parameterSet == ML-DSA-44, signatureInterface == external, preHash == pure, "
            "externalMu == false; every empty-context case plus the shortest-message case "
            "for each distinct `reason`",
            "unused fields (sk, hashAlg, deferred) dropped",
        ),
        "tests": tests,
    }
