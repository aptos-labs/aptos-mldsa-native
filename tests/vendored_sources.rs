// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-mldsa-native/blob/main/LICENSE

//! Checks, offline, that the vendored mldsa-native sources are exactly the ones recorded in
//! `PROVENANCE` (as produced by `revendor.sh` from the upstream tag): same set of files, same
//! SHA-256 for each, and the tag/commit that `src/lib.rs` advertises.

use aptos_mldsa_native::{MLDSA_NATIVE_COMMIT, MLDSA_NATIVE_TAG};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
};

fn crate_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

struct Provenance {
    fields: BTreeMap<String, String>,
    /// Relative path (with `/` separators) -> lowercase hex SHA-256.
    files: BTreeMap<String, String>,
}

fn parse_provenance() -> Provenance {
    let text = fs::read_to_string(crate_dir().join("PROVENANCE")).expect("read PROVENANCE");
    let mut fields = BTreeMap::new();
    let mut files = BTreeMap::new();
    for line in text.lines() {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some((hash, path)) = line.split_once("  ")
            && hash.len() == 64
            && hash.bytes().all(|b| b.is_ascii_hexdigit())
        {
            let previous = files.insert(path.to_string(), hash.to_ascii_lowercase());
            assert!(
                previous.is_none(),
                "duplicate PROVENANCE entry for {}",
                path
            );
            continue;
        }
        let (key, value) = line
            .split_once(": ")
            .unwrap_or_else(|| panic!("malformed PROVENANCE line: {:?}", line));
        fields.insert(key.to_string(), value.to_string());
    }
    Provenance { fields, files }
}

fn collect_files(root: &Path, dir: &Path, out: &mut Vec<String>) {
    for entry in fs::read_dir(dir).expect("read vendored directory") {
        let path = entry.expect("directory entry").path();
        if path.is_dir() {
            collect_files(root, &path, out);
        } else {
            let relative = path
                .strip_prefix(root)
                .expect("path under the vendored root")
                .components()
                .map(|c| c.as_os_str().to_str().expect("UTF-8 path"))
                .collect::<Vec<_>>()
                .join("/");
            out.push(relative);
        }
    }
}

#[test]
fn provenance_matches_the_advertised_release() {
    let p = parse_provenance();
    assert_eq!(p.fields["tag"], MLDSA_NATIVE_TAG);
    assert_eq!(p.fields["commit"], MLDSA_NATIVE_COMMIT);
    assert_eq!(
        p.fields["repository"],
        "https://github.com/pq-code-package/mldsa-native"
    );
    assert_eq!(p.fields["modifications"], "none");
}

#[test]
fn vendored_files_match_provenance_hashes() {
    let p = parse_provenance();
    let root = crate_dir().join("mldsa-native");

    let mut on_disk = vec![];
    collect_files(&root, &root, &mut on_disk);
    on_disk.sort();
    let recorded: Vec<String> = p.files.keys().cloned().collect();
    assert_eq!(
        on_disk, recorded,
        "the files under mldsa-native/ differ from the ones listed in PROVENANCE"
    );

    for (path, expected) in &p.files {
        let bytes = fs::read(root.join(path)).expect("read vendored file");
        let actual = hex::encode(Sha256::digest(&bytes));
        assert_eq!(
            &actual, expected,
            "mldsa-native/{} differs from upstream {} (vendored files must not be modified; see \
             revendor.sh)",
            path, MLDSA_NATIVE_TAG
        );
    }

    // The portable implementation is there, and the native (assembly) backends are not.
    for required in [
        "LICENSE",
        "mldsa/mldsa_native.c",
        "mldsa/mldsa_native.h",
        "mldsa/src/sign.c",
    ] {
        assert!(p.files.contains_key(required), "missing {}", required);
    }
    assert!(
        p.files
            .keys()
            .all(|f| !f.contains("/native/") && !f.ends_with(".S")),
        "native backends must not be vendored"
    );
}
