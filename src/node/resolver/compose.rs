//! Replies put together from single records, for a system that only hands
//! out those: iOS's `DNSServiceQueryRecord` (Android's `rawQuery` gives the
//! whole reply). Its names are text, with `\.`, `\\` and `\DDD` (decimal)
//! for characters that would otherwise mean something else.

use super::{
    Ask,
    query::{HEADER_LEN, Query},
};

const MAX_LABEL: usize = 63;
/// A name's longest wire form, with its lengths.
const MAX_NAME: usize = 255;
/// More than any reply has room for.
const MAX_MESSAGE: usize = u16::MAX as usize;

/// A record, as the system gave it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Record {
    pub name: String,
    pub rtype: u16,
    pub class: u16,
    pub ttl: u32,
    /// As in a message, without compressed names.
    pub data: Vec<u8>,
}

/// What an `Ask` asks for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Question {
    /// Escaped as above.
    pub name: String,
    pub rtype: u16,
    pub class: u16,
}

impl Ask {
    /// The question, for the system.
    pub fn question(&self) -> Option<Question> {
        let query = Query::parse(&self.msg).ok()?;
        Some(Question {
            // no dots within labels (see `read_name_as`)
            name: query.name.replace('\\', "\\\\") + ".",
            rtype: query.qtype,
            class: query.class(),
        })
    }

    /// The reply with these answers, in their order, and `rcode`. `None` if
    /// a record can't be in a message.
    pub fn reply(&self, rcode: u8, records: &[Record]) -> Option<Vec<u8>> {
        let query = Query::parse(&self.msg).ok()?;
        // the question, and an OPT record at the end if the client sent one
        let empty = query.error(u16::from(rcode & 0xf));
        let (head, opt) = empty.split_at(query.question_end());
        let mut msg = head.to_vec();
        for record in records {
            msg.extend(encode_name(&record.name)?);
            msg.extend(record.rtype.to_be_bytes());
            msg.extend(record.class.to_be_bytes());
            msg.extend(record.ttl.to_be_bytes());
            msg.extend(u16::try_from(record.data.len()).ok()?.to_be_bytes());
            msg.extend(&record.data);
            if msg.len() > MAX_MESSAGE {
                return None;
            }
        }
        // the header's answer count (every record takes 11 bytes or more,
        // so there are fewer than a u16 holds)
        let count = u16::try_from(records.len()).ok()?;
        msg[6..8].copy_from_slice(&count.to_be_bytes());
        msg.extend(opt);
        debug_assert!(msg.len() >= HEADER_LEN);
        (msg.len() <= MAX_MESSAGE).then_some(msg)
    }
}

/// A name's wire form, from its escaped text, with or without the dot at
/// the end.
fn encode_name(text: &str) -> Option<Vec<u8>> {
    let mut wire = Vec::with_capacity(text.len() + 2);
    let mut label = Vec::new();
    let mut bytes = text.bytes();
    if text != "." {
        while let Some(b) = bytes.next() {
            match b {
                b'.' => push_label(&mut wire, &mut label)?,
                b'\\' => label.push(match bytes.next()? {
                    hundreds @ b'0'..=b'9' => {
                        let mut value = u16::from(hundreds - b'0');
                        for _ in 0..2 {
                            let digit = bytes.next().filter(u8::is_ascii_digit)?;
                            value = value * 10 + u16::from(digit - b'0');
                        }
                        u8::try_from(value).ok()?
                    }
                    escaped => escaped,
                }),
                b => label.push(b),
            }
        }
        if !label.is_empty() {
            push_label(&mut wire, &mut label)?;
        }
    }
    wire.push(0);
    (wire.len() <= MAX_NAME).then_some(wire)
}

fn push_label(wire: &mut Vec<u8>, label: &mut Vec<u8>) -> Option<()> {
    if label.is_empty() || label.len() > MAX_LABEL {
        return None;
    }
    wire.push(label.len() as u8);
    wire.append(label);
    Some(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::node::{dns::read_name_as, resolver::query::tests::query};

    fn ask(name: &str, edns: Option<u16>) -> Ask {
        Ask {
            id: 1,
            msg: query(0x1234, name, edns),
        }
    }

    fn record(name: &str, rtype: u16, data: &[u8]) -> Record {
        Record {
            name: name.into(),
            rtype,
            class: 1,
            ttl: 300,
            data: data.into(),
        }
    }

    #[test]
    fn questions() {
        let question = ask("Host.corp.example", None).question().unwrap();
        assert_eq!(question.name, "host.corp.example.");
        assert_eq!((question.rtype, question.class), (1, 1));
        assert_eq!(
            ask("a\\b.example", None).question().unwrap().name,
            "a\\\\b.example."
        );
    }

    /// The records of a reply, after its question, as (name, type, data).
    fn answers(msg: &[u8], mut pos: usize) -> Vec<(Vec<u8>, u16, Vec<u8>)> {
        let mut records = Vec::new();
        while pos < msg.len() {
            let (name, next) = read_name_as(msg, pos, false).unwrap();
            let len = usize::from(u16::from_be_bytes([msg[next + 8], msg[next + 9]]));
            let rtype = u16::from_be_bytes([msg[next], msg[next + 1]]);
            let end = next + 10 + len;
            records.push((name, rtype, msg[next + 10..end].to_vec()));
            pos = end;
        }
        records
    }

    #[test]
    fn replies_from_records() {
        for edns in [None, Some(1232)] {
            let ask = ask("www.corp.example", edns);
            let cname = b"\x03web\x04corp\x07example\x00";
            let records = [
                record("www.corp.example.", 5, cname),
                record("web.corp.example.", 1, &[10, 0, 0, 1]),
            ];
            let msg = ask.reply(0, &records).unwrap();
            assert_eq!(msg[..2], [0x12, 0x34]);
            // a reply, without an error
            assert_eq!((msg[2] & 0x80, msg[3] & 0xf), (0x80, 0));
            let additionals = u8::from(edns.is_some());
            assert_eq!(msg[4..12], [0, 1, 0, 2, 0, 0, 0, additionals]);
            let question_end = Query::parse(&ask.msg).unwrap().question_end();
            let mut got = answers(&msg, question_end);
            if edns.is_some() {
                assert_eq!(got.pop().unwrap().1, 41);
            }
            assert_eq!(
                got,
                [
                    (b"www.corp.example".to_vec(), 5, cname.to_vec()),
                    (b"web.corp.example".to_vec(), 1, vec![10, 0, 0, 1]),
                ]
            );
            // and one the resolver takes for this query
            assert!(
                Query::parse(&ask.msg)
                    .unwrap()
                    .reply(&msg, 0x1234)
                    .is_some()
            );
        }
    }

    #[test]
    fn negative_replies() {
        let msg = ask("nope.corp.example", None).reply(3, &[]).unwrap();
        assert_eq!(msg[3] & 0xf, 3);
        assert_eq!(msg[6..8], [0, 0]);
    }

    #[test]
    fn names() {
        assert_eq!(encode_name("a.bc.").unwrap(), b"\x01a\x02bc\x00");
        assert_eq!(encode_name("a.bc").unwrap(), b"\x01a\x02bc\x00");
        assert_eq!(encode_name(".").unwrap(), b"\x00");
        assert_eq!(encode_name("").unwrap(), b"\x00");
        assert_eq!(
            encode_name("a\\.b\\\\\\032.").unwrap(),
            b"\x05a.b\\\x20\x00"
        );
        for bad in ["a..b", ".a", "a\\", "a\\25", "a\\256.b", "a\\2x5"] {
            assert_eq!(encode_name(bad), None, "{bad}");
        }
        assert_eq!(encode_name(&"a".repeat(64)), None);
        assert!(encode_name(&"a".repeat(63)).is_some());
        assert_eq!(encode_name(&"abc.".repeat(64)), None);
    }

    #[test]
    fn too_much() {
        let data = vec![0; 40_000];
        let records = [record("a.", 16, &data), record("a.", 16, &data)];
        assert!(ask("a", None).reply(0, &records[..1]).is_some());
        assert_eq!(ask("a", None).reply(0, &records), None);
        let huge = [record("a.", 16, &vec![0; 70_000])];
        assert_eq!(ask("a", None).reply(0, &huge), None);
    }
}
