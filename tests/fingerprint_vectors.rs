//! The fingerprint words and identicon, plain and in colour, against
//! noiseshell_go's `fingerprint.Show` (testdata/fingerprint_vectors.json).

mod common;

use noisesh::fingerprint;

#[test]
fn show_matches_go() {
    let vectors: serde_json::Value =
        serde_json::from_str(&common::testdata("fingerprint_vectors.json")).unwrap();
    let vectors = vectors.as_array().unwrap();
    assert!(!vectors.is_empty());
    for v in vectors {
        let fp = v["fingerprint"].as_str().unwrap();
        let scheme = v["scheme"].as_str().unwrap();
        assert_eq!(fingerprint::words(fp).unwrap(), v["words"], "{fp}");
        assert_eq!(
            fingerprint::show(fp, scheme, false).unwrap(),
            v["plain"],
            "{fp}"
        );
        assert_eq!(
            fingerprint::show(fp, scheme, true).unwrap(),
            v["colour"],
            "{fp}"
        );
    }
}
