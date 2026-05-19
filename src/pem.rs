use std::cmp::min;

use base64::{Engine, prelude::BASE64_STANDARD};

/// Encode binary data as human-readable PEM. This also applies
/// the PEM header `----- BEGIN/END WEFT <label> -----`.
pub fn encode_pem(data: &[u8], label: &str) -> String {
    let raw = BASE64_STANDARD.encode(data);
    let mut result = format!("----- BEGIN WEFT {} -----\n", label);
    let mut index = 0;
    while index < raw.len() {
        let chunk = &raw[index..min(index + 64, raw.len())];
        result += &format!("{}\n", chunk);
        index += 64;
    }
    result += &format!("----- END WEFT {} -----\n", label);
    result
}

/// A generic error that occurs during PEM decoding.
#[derive(Debug)]
pub struct PemDecodeError {}

/// Decode PEM-encoded binary data. If the data does not begin and end with
/// `----- BEGIN/END WEFT <label> ----`, an error is returned. Similarly if
/// the included data is not correctly Base64-encoded.
pub fn decode_pem(data: &str, label: &str) -> Result<Vec<u8>, PemDecodeError> {
    let begin = format!("----- BEGIN WEFT {} -----\n", label);
    let end = format!("----- END WEFT {} -----\n", label);
    if !data.starts_with(&begin) || !data.ends_with(&end) {
        Err(PemDecodeError {})
    } else {
        let stripped = &data[begin.len()..data.len() - end.len()].replace("\n", "");
        match BASE64_STANDARD.decode(&stripped) {
            Ok(decoded) => Ok(decoded),
            Err(_) => Err(PemDecodeError {}),
        }
    }
}
