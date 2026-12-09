//! Strict CBOR decoding with ciborium, until every caller uses `Value`.
//!
//! `ciborium::from_reader` stops after the first item and ignores whatever
//! follows. Wherever bytes are signed or hashed, that lets an attacker append
//! data that one side ignores and the other side reads, so every decoder in
//! Weft goes through [`decode`], which rejects trailing bytes.

use serde::de::DeserializeOwned;
use zeroize::Zeroizing;

/// Decode exactly one CBOR item that spans all of `bytes`. ciborium copies
/// short strings through a scratch buffer; ours is wiped afterwards, since
/// some of what we decode are secret keys.
pub fn decode<T: DeserializeOwned>(bytes: &[u8]) -> Option<T> {
    let mut scratch = Zeroizing::new([0u8; 4096]);
    let mut rest = bytes;
    let value = ciborium::de::from_reader_with_buffer(&mut rest, &mut scratch[..]).ok()?;
    rest.is_empty().then_some(value)
}

/// Deserialize a map that ignores unknown fields (message 1, the body of
/// message 2, a certificate's TBS) from its decoded CBOR value. It must be a
/// map with distinct text keys: serde would take an integer key for the
/// index of a field, which would give the same contents a second encoding,
/// and a duplicate unknown key would be skipped without notice.
pub fn from_map<T: DeserializeOwned>(value: &ciborium::Value) -> Option<T> {
    text_keys(value).then(|| value.deserialized().ok())?
}

/// Whether `value` is a map whose keys are distinct text strings.
pub fn text_keys(value: &ciborium::Value) -> bool {
    let Some(map) = value.as_map() else {
        return false;
    };
    let mut keys = std::collections::HashSet::new();
    map.iter()
        .all(|(key, _)| key.as_text().is_some_and(|k| keys.insert(k)))
}

/// Decode exactly one CBOR item followed by nothing but zero bytes: a
/// padded payload, decrypted (see "Padding" in docs/wire-format.md). Only
/// for data inside a tunnel: the padding is authenticated there, while
/// signed or hashed data must use [`decode`].
pub fn decode_padded<T: DeserializeOwned>(bytes: &[u8]) -> Option<T> {
    let mut scratch = Zeroizing::new([0u8; 4096]);
    let mut rest = bytes;
    let value = ciborium::de::from_reader_with_buffer(&mut rest, &mut scratch[..]).ok()?;
    rest.iter().all(|&b| b == 0).then_some(value)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ciborium::Value;

    fn encode(value: &Value) -> Vec<u8> {
        let mut out = Vec::new();
        ciborium::into_writer(value, &mut out).unwrap();
        out
    }

    #[test]
    fn decodes_a_complete_item() {
        let value = Value::Array(vec![Value::Integer(1.into()), Value::Bytes(vec![2; 300])]);
        assert_eq!(decode::<Value>(&encode(&value)), Some(value));
    }

    #[test]
    fn rejects_trailing_bytes() {
        let mut bytes = encode(&Value::Bytes(vec![7; 10]));
        bytes.push(0);
        assert_eq!(decode::<Value>(&bytes), None);
        // a second complete item counts as trailing bytes too
        let mut two = encode(&Value::Integer(1.into()));
        two.extend(encode(&Value::Integer(2.into())));
        assert_eq!(decode::<Value>(&two), None);
    }

    #[test]
    fn padded_items() {
        let mut bytes = encode(&Value::Bytes(vec![7; 10]));
        assert_eq!(
            decode_padded::<Value>(&bytes),
            Some(Value::Bytes(vec![7; 10]))
        );
        bytes.extend([0; 5]);
        assert_eq!(
            decode_padded::<Value>(&bytes),
            Some(Value::Bytes(vec![7; 10]))
        );
        // padding is zeros only
        bytes.push(1);
        assert_eq!(decode_padded::<Value>(&bytes), None);
    }

    #[test]
    fn rejects_truncated_items() {
        let bytes = encode(&Value::Bytes(vec![7; 10]));
        assert_eq!(decode::<Value>(&bytes[..bytes.len() - 1]), None);
        assert_eq!(decode::<Value>(&[]), None);
    }
}
