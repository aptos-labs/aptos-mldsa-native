# Copyright (c) Aptos Foundation
# Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-mldsa-native/blob/main/LICENSE
"""Reading and writing vector files, shared by acvp.py and wycheproof.py."""

import hashlib
import json
import os

# The `generator` recorded in each output file's `source` block.
GENERATOR = "tests/vectors/trim/main.py"


def sha256_hex(hex_str):
    return hashlib.sha256(bytes.fromhex(hex_str)).hexdigest()


def load(path):
    with open(path) as f:
        return json.load(f)


def dump(path, obj):
    with open(path, "w") as f:
        json.dump(obj, f, indent=1)
        f.write("\n")
    print(f"wrote {path}: {os.path.getsize(path)} bytes")
