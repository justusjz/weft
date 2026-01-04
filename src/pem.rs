use std::cmp::min;

use base64::{Engine, prelude::BASE64_STANDARD};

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

pub fn decode_pem(data: &str, label: &str) -> Vec<u8> {
    let begin = format!("----- BEGIN WEFT {} -----\n", label);
    let end = format!("----- END WEFT {} -----\n", label);
    if !data.starts_with(&begin) || !data.ends_with(&end) {
        panic!("invalid PEM input: expected {}", label)
    }
    let stripped = &data[begin.len()..data.len() - end.len()].replace("\n", "");
    BASE64_STANDARD.decode(&stripped).unwrap()
}
