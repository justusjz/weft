//! CBOR (RFC 8949), only the subset Weft uses: unsigned and negative
//! integers, byte and text strings, arrays, maps, `true`, `false` and
//! `null`. See "Encoding" in docs/wire-format.md.
//!
//! Decoding is strict, since some of what it decodes comes from anyone
//! (message 1 of the handshake). It rejects:
//! - anything outside the subset: tags, floats, other simple values;
//! - indefinite lengths, and integers, lengths and counts not in their
//!   shortest form;
//! - map keys other than unsigned integers and text strings, and duplicate
//!   keys;
//! - nesting deeper than `MAX_DEPTH`;
//! - text strings that aren't UTF-8;
//! - trailing bytes: a value must span exactly the bytes it's decoded from.
//!   Wherever bytes are signed or hashed, trailing bytes would be data that
//!   one side ignores and the other side reads.
//!
//! What's left is the deterministic encoding of RFC 8949, section 4.2.1,
//! except that map keys may come in any order: ciborium, which Weft used
//! before, wrote them in the order of the fields. `decode_deterministic`
//! also requires them sorted. Encoding always sorts them.
//!
//! Strings are borrowed from the decoded bytes, so decoding copies nothing.

// until the callers move over from `legacy`
#![allow(dead_code)]

use std::borrow::Cow;

pub mod legacy;
pub use legacy::decode;

/// How deeply arrays and maps may nest (the top level is depth 0).
pub const MAX_DEPTH: usize = 16;

const MAJOR_UINT: u8 = 0;
const MAJOR_NINT: u8 = 1;
const MAJOR_BYTES: u8 = 2;
const MAJOR_TEXT: u8 = 3;
const MAJOR_ARRAY: u8 = 4;
const MAJOR_MAP: u8 = 5;
const MAJOR_SIMPLE: u8 = 7;

const FALSE: u8 = 20;
const TRUE: u8 = 21;
const NULL: u8 = 22;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Value<'a> {
    Uint(u64),
    /// The negative integer `-1 - n`.
    Nint(u64),
    Bytes(Cow<'a, [u8]>),
    Text(Cow<'a, str>),
    Array(Vec<Value<'a>>),
    /// Keys are unsigned integers or text strings, all distinct.
    Map(Vec<(Value<'a>, Value<'a>)>),
    Bool(bool),
    Null,
}

impl<'a> Value<'a> {
    /// Decode exactly one value spanning all of `bytes`. Map keys may come
    /// in any order.
    pub fn decode(bytes: &'a [u8]) -> Option<Value<'a>> {
        let (value, end) = Decoder::new(bytes, false).run()?;
        (end == bytes.len()).then_some(value)
    }

    /// Like `decode`, but only the deterministic encoding: map keys sorted
    /// too. For data that no signature covers on its own, so that it can't
    /// be re-encoded on the way.
    pub fn decode_deterministic(bytes: &'a [u8]) -> Option<Value<'a>> {
        let (value, end) = Decoder::new(bytes, true).run()?;
        (end == bytes.len()).then_some(value)
    }

    /// Decode one value followed by nothing but zero bytes: a padded
    /// payload, decrypted (see "Padding" in docs/wire-format.md). Only for
    /// data inside a tunnel: the padding is authenticated there, while
    /// signed or hashed data must use `decode`.
    pub fn decode_padded(bytes: &'a [u8]) -> Option<Value<'a>> {
        let (value, end) = Decoder::new(bytes, false).run()?;
        bytes[end..].iter().all(|&b| b == 0).then_some(value)
    }

    /// The deterministic encoding: map keys sorted by their encoded bytes.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.encoded_len());
        self.encode_into(&mut out);
        out
    }

    /// Append the deterministic encoding to `out`.
    pub fn encode_into(&self, out: &mut Vec<u8>) {
        match self {
            Value::Uint(n) => header(out, MAJOR_UINT, *n),
            Value::Nint(n) => header(out, MAJOR_NINT, *n),
            Value::Bytes(b) => {
                header(out, MAJOR_BYTES, b.len() as u64);
                out.extend_from_slice(b);
            }
            Value::Text(t) => {
                header(out, MAJOR_TEXT, t.len() as u64);
                out.extend_from_slice(t.as_bytes());
            }
            Value::Array(items) => {
                header(out, MAJOR_ARRAY, items.len() as u64);
                for item in items {
                    item.encode_into(out);
                }
            }
            Value::Map(pairs) => {
                header(out, MAJOR_MAP, pairs.len() as u64);
                let mut keyed: Vec<(Vec<u8>, &Value)> =
                    pairs.iter().map(|(k, v)| (k.encode(), v)).collect();
                keyed.sort_by(|a, b| a.0.cmp(&b.0));
                debug_assert!(
                    keyed.windows(2).all(|w| w[0].0 != w[1].0),
                    "duplicate map key"
                );
                for (key, value) in keyed {
                    out.extend_from_slice(&key);
                    value.encode_into(out);
                }
            }
            Value::Bool(false) => out.push(MAJOR_SIMPLE << 5 | FALSE),
            Value::Bool(true) => out.push(MAJOR_SIMPLE << 5 | TRUE),
            Value::Null => out.push(MAJOR_SIMPLE << 5 | NULL),
        }
    }

    /// For tests: encode maps in their order, without checking for
    /// duplicate keys, e.g. as ciborium wrote them, or malformed.
    #[cfg(test)]
    pub fn encode_as_is(&self) -> Vec<u8> {
        let mut out = Vec::new();
        self.encode_as_is_into(&mut out);
        out
    }

    #[cfg(test)]
    fn encode_as_is_into(&self, out: &mut Vec<u8>) {
        match self {
            Value::Array(items) => {
                header(out, MAJOR_ARRAY, items.len() as u64);
                for item in items {
                    item.encode_as_is_into(out);
                }
            }
            Value::Map(pairs) => {
                header(out, MAJOR_MAP, pairs.len() as u64);
                for (key, value) in pairs {
                    key.encode_as_is_into(out);
                    value.encode_as_is_into(out);
                }
            }
            other => other.encode_into(out),
        }
    }

    /// The length of the encoding.
    pub fn encoded_len(&self) -> usize {
        match self {
            Value::Uint(n) | Value::Nint(n) => header_len(*n),
            Value::Bytes(b) => header_len(b.len() as u64) + b.len(),
            Value::Text(t) => header_len(t.len() as u64) + t.len(),
            Value::Array(items) => {
                header_len(items.len() as u64) + items.iter().map(Value::encoded_len).sum::<usize>()
            }
            Value::Map(pairs) => {
                header_len(pairs.len() as u64)
                    + pairs
                        .iter()
                        .map(|(k, v)| k.encoded_len() + v.encoded_len())
                        .sum::<usize>()
            }
            Value::Bool(_) | Value::Null => 1,
        }
    }

    /// A map with text keys, the way structures are encoded: `fields` in
    /// any order (encoding sorts them).
    pub fn map(fields: impl IntoIterator<Item = (&'a str, Value<'a>)>) -> Value<'a> {
        Value::Map(
            fields
                .into_iter()
                .map(|(k, v)| (Value::Text(Cow::Borrowed(k)), v))
                .collect(),
        )
    }

    /// An unsigned integer that fits `T` (e.g. `u16`).
    pub fn as_uint<T: TryFrom<u64>>(&self) -> Option<T> {
        match self {
            Value::Uint(n) => T::try_from(*n).ok(),
            _ => None,
        }
    }

    pub fn as_bytes(&self) -> Option<&[u8]> {
        match self {
            Value::Bytes(b) => Some(b),
            _ => None,
        }
    }

    pub fn as_text(&self) -> Option<&str> {
        match self {
            Value::Text(t) => Some(t),
            _ => None,
        }
    }

    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Value::Bool(b) => Some(*b),
            _ => None,
        }
    }

    pub fn as_array(&self) -> Option<&[Value<'a>]> {
        match self {
            Value::Array(items) => Some(items),
            _ => None,
        }
    }

    pub fn as_map(&self) -> Option<&[(Value<'a>, Value<'a>)]> {
        match self {
            Value::Map(pairs) => Some(pairs),
            _ => None,
        }
    }

    pub fn as_map_mut(&mut self) -> Option<&mut Vec<(Value<'a>, Value<'a>)>> {
        match self {
            Value::Map(pairs) => Some(pairs),
            _ => None,
        }
    }

    /// The fields of a map whose keys are all text, the way structures are
    /// encoded. `None` for anything else, also a map with integer keys.
    pub fn fields(&self) -> Option<Fields<'_, 'a>> {
        let pairs = self.as_map()?;
        pairs
            .iter()
            .all(|(k, _)| matches!(k, Value::Text(_)))
            .then_some(Fields(pairs))
    }

    /// The value of the unsigned integer key `key` in a map.
    pub fn get_uint_key(&self, key: u64) -> Option<&Value<'a>> {
        self.as_map()?
            .iter()
            .find(|(k, _)| *k == Value::Uint(key))
            .map(|(_, v)| v)
    }

    /// A copy that borrows nothing.
    pub fn into_owned(self) -> Value<'static> {
        match self {
            Value::Uint(n) => Value::Uint(n),
            Value::Nint(n) => Value::Nint(n),
            Value::Bytes(b) => Value::Bytes(Cow::Owned(b.into_owned())),
            Value::Text(t) => Value::Text(Cow::Owned(t.into_owned())),
            Value::Array(items) => Value::Array(items.into_iter().map(Value::into_owned).collect()),
            Value::Map(pairs) => Value::Map(
                pairs
                    .into_iter()
                    .map(|(k, v)| (k.into_owned(), v.into_owned()))
                    .collect(),
            ),
            Value::Bool(b) => Value::Bool(b),
            Value::Null => Value::Null,
        }
    }
}

impl From<u64> for Value<'_> {
    fn from(n: u64) -> Self {
        Value::Uint(n)
    }
}

impl From<bool> for Value<'_> {
    fn from(b: bool) -> Self {
        Value::Bool(b)
    }
}

impl<'a> From<&'a [u8]> for Value<'a> {
    fn from(b: &'a [u8]) -> Self {
        Value::Bytes(Cow::Borrowed(b))
    }
}

impl From<Vec<u8>> for Value<'_> {
    fn from(b: Vec<u8>) -> Self {
        Value::Bytes(Cow::Owned(b))
    }
}

impl<'a> From<&'a str> for Value<'a> {
    fn from(t: &'a str) -> Self {
        Value::Text(Cow::Borrowed(t))
    }
}

impl From<String> for Value<'_> {
    fn from(t: String) -> Self {
        Value::Text(Cow::Owned(t))
    }
}

/// The fields of a map with text keys (see `Value::fields`).
#[derive(Clone, Copy)]
pub struct Fields<'v, 'a>(&'v [(Value<'a>, Value<'a>)]);

impl<'v, 'a> Fields<'v, 'a> {
    pub fn get(&self, name: &str) -> Option<&'v Value<'a>> {
        self.iter().find(|(k, _)| *k == name).map(|(_, v)| v)
    }

    /// Whether every field is one of `known`: for strict maps, which
    /// reject unknown fields.
    pub fn only(&self, known: &[&str]) -> bool {
        self.iter().all(|(k, _)| known.contains(&k))
    }

    /// The fields in their encoded order.
    pub fn iter(&self) -> impl Iterator<Item = (&'v str, &'v Value<'a>)> + use<'v, 'a> {
        self.0.iter().map(|(k, v)| (k.as_text().unwrap(), v))
    }
}

/// Append the header of an item of major type `major` with argument `n`, in
/// its shortest form.
fn header(out: &mut Vec<u8>, major: u8, n: u64) {
    let major = major << 5;
    match n {
        0..=23 => out.push(major | n as u8),
        24..=0xff => out.extend([major | 24, n as u8]),
        0x100..=0xffff => {
            out.push(major | 25);
            out.extend((n as u16).to_be_bytes());
        }
        0x1_0000..=0xffff_ffff => {
            out.push(major | 26);
            out.extend((n as u32).to_be_bytes());
        }
        _ => {
            out.push(major | 27);
            out.extend(n.to_be_bytes());
        }
    }
}

fn header_len(n: u64) -> usize {
    match n {
        0..=23 => 1,
        24..=0xff => 2,
        0x100..=0xffff => 3,
        0x1_0000..=0xffff_ffff => 5,
        _ => 9,
    }
}

struct Decoder<'a> {
    bytes: &'a [u8],
    pos: usize,
    /// Whether map keys must be sorted.
    sorted: bool,
}

impl<'a> Decoder<'a> {
    fn new(bytes: &'a [u8], sorted: bool) -> Decoder<'a> {
        Decoder {
            bytes,
            pos: 0,
            sorted,
        }
    }

    /// Decode one value; returns it and where it ends.
    fn run(mut self) -> Option<(Value<'a>, usize)> {
        let value = self.value(0)?;
        Some((value, self.pos))
    }

    fn take(&mut self, n: u64) -> Option<&'a [u8]> {
        let end = self.pos.checked_add(usize::try_from(n).ok()?)?;
        let taken = self.bytes.get(self.pos..end)?;
        self.pos = end;
        Some(taken)
    }

    fn remaining(&self) -> u64 {
        (self.bytes.len() - self.pos) as u64
    }

    /// The argument of a header with additional information `info`, which
    /// must be in its shortest form. Not indefinite (31), nor reserved
    /// (28 to 30).
    fn argument(&mut self, info: u8) -> Option<u64> {
        let (n, min) = match info {
            0..=23 => return Some(info.into()),
            24 => (u64::from(self.take(1)?[0]), 24),
            25 => (
                u64::from(u16::from_be_bytes(self.take(2)?.try_into().ok()?)),
                0x100,
            ),
            26 => (
                u64::from(u32::from_be_bytes(self.take(4)?.try_into().ok()?)),
                0x1_0000,
            ),
            27 => (
                u64::from_be_bytes(self.take(8)?.try_into().ok()?),
                0x1_0000_0000,
            ),
            _ => return None,
        };
        (n >= min).then_some(n)
    }

    fn value(&mut self, depth: usize) -> Option<Value<'a>> {
        let initial = *self.take(1)?.first()?;
        let (major, info) = (initial >> 5, initial & 0x1f);
        if major == MAJOR_SIMPLE {
            return match info {
                FALSE => Some(Value::Bool(false)),
                TRUE => Some(Value::Bool(true)),
                NULL => Some(Value::Null),
                // floats, `undefined`, other simple values, "break"
                _ => None,
            };
        }
        let n = self.argument(info)?;
        match major {
            MAJOR_UINT => Some(Value::Uint(n)),
            MAJOR_NINT => Some(Value::Nint(n)),
            MAJOR_BYTES => Some(Value::Bytes(Cow::Borrowed(self.take(n)?))),
            MAJOR_TEXT => {
                let text = std::str::from_utf8(self.take(n)?).ok()?;
                Some(Value::Text(Cow::Borrowed(text)))
            }
            MAJOR_ARRAY if depth < MAX_DEPTH => {
                // every item takes at least a byte: never reserve more
                // than the input could hold
                if n > self.remaining() {
                    return None;
                }
                let mut items = Vec::with_capacity(n as usize);
                for _ in 0..n {
                    items.push(self.value(depth + 1)?);
                }
                Some(Value::Array(items))
            }
            MAJOR_MAP if depth < MAX_DEPTH => {
                if n > self.remaining() / 2 {
                    return None;
                }
                let mut pairs = Vec::with_capacity(n as usize);
                // each key's encoding, to find duplicates (and check the
                // order): encodings are unique, so equal keys have equal
                // bytes
                let mut keys: Vec<&'a [u8]> = Vec::with_capacity(n as usize);
                for _ in 0..n {
                    let start = self.pos;
                    let key = self.value(depth + 1)?;
                    if !matches!(key, Value::Uint(_) | Value::Text(_)) {
                        return None;
                    }
                    keys.push(&self.bytes[start..self.pos]);
                    pairs.push((key, self.value(depth + 1)?));
                }
                let in_order = keys.windows(2).all(|w| w[0] < w[1]);
                if !in_order {
                    if self.sorted {
                        return None;
                    }
                    keys.sort_unstable();
                    if keys.windows(2).any(|w| w[0] == w[1]) {
                        return None;
                    }
                }
                Some(Value::Map(pairs))
            }
            // tags; arrays and maps nested too deeply
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    /// Examples from RFC 8949, appendix A, in our subset.
    #[test]
    fn rfc_examples() {
        let cases: Vec<(&str, Value)> = vec![
            ("00", Value::Uint(0)),
            ("17", Value::Uint(23)),
            ("1818", Value::Uint(24)),
            ("1903e8", Value::Uint(1000)),
            ("1a000f4240", Value::Uint(1_000_000)),
            ("1b000000e8d4a51000", Value::Uint(1_000_000_000_000)),
            ("1bffffffffffffffff", Value::Uint(u64::MAX)),
            ("20", Value::Nint(0)),
            ("3863", Value::Nint(99)),
            ("f4", Value::Bool(false)),
            ("f5", Value::Bool(true)),
            ("f6", Value::Null),
            ("40", Value::from(&[][..])),
            ("4401020304", Value::from(&[1, 2, 3, 4][..])),
            ("60", Value::from("")),
            ("6449455446", Value::from("IETF")),
            ("62c3bc", Value::from("\u{fc}")),
            ("80", Value::Array(vec![])),
            (
                "83010203",
                Value::Array(vec![1u64.into(), 2u64.into(), 3u64.into()]),
            ),
            ("a0", Value::Map(vec![])),
            (
                "a201020304",
                Value::Map(vec![(1u64.into(), 2u64.into()), (3u64.into(), 4u64.into())]),
            ),
            (
                "a26161016162820203",
                Value::map([
                    ("a", 1u64.into()),
                    ("b", Value::Array(vec![2u64.into(), 3u64.into()])),
                ]),
            ),
        ];
        for (encoded, value) in cases {
            let bytes = hex(encoded);
            assert_eq!(Value::decode(&bytes).as_ref(), Some(&value), "{encoded}");
            assert_eq!(Value::decode_deterministic(&bytes).as_ref(), Some(&value));
            assert_eq!(value.encode(), bytes, "{encoded}");
            assert_eq!(value.encoded_len(), bytes.len());
        }
    }

    #[test]
    fn rejects_what_is_outside_the_subset() {
        for encoded in [
            // floats: half, single, double precision
            "f93c00",
            "fa47c35000",
            "fb3ff199999999999a",
            // undefined, simple values, "break"
            "f7",
            "f0",
            "f820",
            "ff",
            // tags: a date, a bignum, a self-described CBOR tag
            "c074323031332d30332d32315432303a30343a30305a",
            "c249010000000000000000",
            "d9d9f700",
            // indefinite lengths: bytes, text, array, map
            "5f42010243030405ff",
            "7f657374726561646d696e67ff",
            "9f018202039f0405ffff",
            "bf61610161629f0203ffff",
            // reserved additional information
            "1c",
            "5d",
            // map keys other than unsigned integers and text
            "a1200a",
            "a1410a0a",
            "a1800a",
            "a1f40a",
            // text that isn't UTF-8
            "62c328",
        ] {
            let bytes = hex(encoded);
            assert_eq!(Value::decode(&bytes), None, "{encoded}");
        }
    }

    #[test]
    fn rejects_longer_forms() {
        for encoded in [
            "1817",
            "190017",
            "1900ff",
            "1a0000ffff",
            "1b00000000ffffffff",
            "3817",
            "5801ff",
            "780161",
            "980101",
            "b8010101",
        ] {
            let bytes = hex(encoded);
            assert_eq!(Value::decode(&bytes), None, "{encoded}");
        }
    }

    #[test]
    fn rejects_truncated_and_trailing_bytes() {
        let bytes = Value::from(&[7u8; 30][..]).encode();
        for len in 0..bytes.len() {
            assert_eq!(Value::decode(&bytes[..len]), None, "{len}");
        }
        let mut trailing = bytes.clone();
        trailing.push(0);
        assert_eq!(Value::decode(&trailing), None);
        // a second complete value is trailing bytes too
        let mut two = Value::Uint(1).encode();
        two.extend(Value::Uint(2).encode());
        assert_eq!(Value::decode(&two), None);
    }

    #[test]
    fn padded_values() {
        let mut bytes = Value::from(&[7u8; 10][..]).encode();
        let value = Value::from(vec![7u8; 10]);
        assert_eq!(Value::decode_padded(&bytes), Some(value.clone()));
        bytes.extend([0; 5]);
        assert_eq!(Value::decode_padded(&bytes), Some(value));
        // padding is zeros only
        bytes.push(1);
        assert_eq!(Value::decode_padded(&bytes), None);
    }

    #[test]
    fn map_key_order_and_duplicates() {
        // keys in field order, as ciborium wrote them ("version" before
        // "name"): accepted, but not as the deterministic encoding
        let unsorted = hex("a26776657273696f6e01646e616d656178");
        let value = Value::decode(&unsorted).unwrap();
        assert_eq!(Value::decode_deterministic(&unsorted), None);
        // encoding sorts them: shorter keys first
        let sorted = value.encode();
        assert_eq!(sorted, hex("a2646e616d6561786776657273696f6e01"));
        let decoded = Value::decode_deterministic(&sorted).unwrap();
        assert_eq!(decoded.encode(), sorted);
        // integer keys sort before text keys, and by their encoding
        let mixed = Value::Map(vec![
            ("a".into(), Value::Null),
            (Value::Uint(300), Value::Null),
            (Value::Uint(7), Value::Null),
        ]);
        assert_eq!(mixed.encode(), hex("a307f619012cf66161f6"));
        // duplicates, adjacent or not, also with keys out of order
        for encoded in [
            "a2616101616102",
            "a3616101616202616103",
            "a3616201616101616203",
        ] {
            let bytes = hex(encoded);
            assert_eq!(Value::decode(&bytes), None, "{encoded}");
        }
    }

    #[test]
    fn depth_limit() {
        let nested = |depth: usize| {
            let mut bytes = vec![0x81; depth];
            bytes.push(0);
            bytes
        };
        assert!(Value::decode(&nested(MAX_DEPTH)).is_some());
        assert_eq!(Value::decode(&nested(MAX_DEPTH + 1)), None);
        // maps count too
        let mut maps = vec![];
        for _ in 0..=MAX_DEPTH {
            maps.extend([0xa1, 0x00]);
        }
        maps.push(0);
        assert_eq!(Value::decode(&maps), None);
    }

    #[test]
    fn counts_beyond_the_input() {
        // a huge array or map announced in a few bytes
        for encoded in [
            "9bffffffffffffffff",
            "9a00010000",
            "bbffffffffffffffff",
            "b9ffff00",
        ] {
            let bytes = hex(encoded);
            assert_eq!(Value::decode(&bytes), None, "{encoded}");
        }
    }

    /// What ciborium wrote decodes, and re-encodes to what ciborium reads
    /// back as the same value (until ciborium is gone).
    #[test]
    fn reads_what_ciborium_writes() {
        use ciborium::Value as C;
        let theirs = C::Map(vec![
            ("version".into(), C::Integer(1.into())),
            ("name".into(), C::Text("node".into())),
            ("addresses".into(), C::Array(vec![C::Bytes(vec![0xfd; 17])])),
            ("big".into(), C::Integer(u64::MAX.into())),
            ("psk".into(), C::Bool(true)),
            (
                "public_key".into(),
                // already in deterministic order (shorter keys first), so
                // that only the outer map's order differs below
                C::Map(vec![
                    ("key".into(), C::Bytes(vec![7; 300])),
                    ("algorithm".into(), C::Integer(3.into())),
                ]),
            ),
            ("nothing".into(), C::Null),
        ]);
        let mut bytes = Vec::new();
        ciborium::into_writer(&theirs, &mut bytes).unwrap();
        let ours = Value::decode(&bytes).unwrap();
        assert_eq!(ours.encoded_len(), bytes.len());
        let fields = ours.fields().unwrap();
        assert_eq!(fields.get("version"), Some(&Value::Uint(1)));
        assert_eq!(fields.get("big"), Some(&Value::Uint(u64::MAX)));
        let back: C = ciborium::from_reader(ours.encode().as_slice()).unwrap();
        let sorted = |v: C| {
            let mut m = v.into_map().unwrap();
            m.sort_by(|a, b| a.0.as_text().cmp(&b.0.as_text()));
            m
        };
        assert_eq!(sorted(back), sorted(theirs));
    }

    #[test]
    fn fields() {
        let value = Value::map([("b", 2u64.into()), ("a", "x".into())]);
        let fields = value.fields().unwrap();
        assert_eq!(fields.get("a").and_then(Value::as_text), Some("x"));
        assert_eq!(fields.get("b").and_then(Value::as_uint::<u8>), Some(2));
        assert_eq!(fields.get("c"), None);
        assert!(fields.only(&["a", "b", "c"]));
        assert!(!fields.only(&["a"]));
        // integer keys aren't fields
        let ints = Value::Map(vec![(Value::Uint(0), Value::Null)]);
        assert!(ints.fields().is_none());
        assert_eq!(ints.get_uint_key(0), Some(&Value::Null));
        assert_eq!(Value::Uint(300).as_uint::<u8>(), None);
    }
}
