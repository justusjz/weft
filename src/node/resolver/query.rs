//! The applications' queries to the resolver, and the replies Weft makes up
//! itself (errors).
//!
//! Weft forwards, it doesn't resolve: a query goes upstream as it came,
//! and the upstream reply comes back as it is. Only what isn't a query we
//! can forward gets an answer of our own: a malformed query FORMERR,
//! another opcode NOTIMP, and a query nobody answered SERVFAIL.

use std::net::IpAddr;

use crate::node::dns::{TYPE_OPT, read_name_as};

pub const HEADER_LEN: usize = 12;

const FLAG_QR: u16 = 0x8000;
const FLAG_AA: u16 = 0x0400;
const FLAG_TC: u16 = 0x0200;
const FLAG_RD: u16 = 0x0100;
/// Recursion available: we answer whatever we're asked, through others.
const FLAG_RA: u16 = 0x0080;

pub const RCODE_FORMERR: u16 = 1;
pub const RCODE_SERVFAIL: u16 = 2;
pub const RCODE_NOTIMP: u16 = 4;
pub const RCODE_REFUSED: u16 = 5;

const TYPE_A: u16 = 1;
const TYPE_NS: u16 = 2;
const TYPE_AAAA: u16 = 28;
const CLASS_IN: u16 = 1;

/// The size of UDP replies without EDNS (RFC 1035).
const PLAIN_UDP_SIZE: u16 = 512;
/// The size of UDP replies we offer with EDNS, and the most we send to a
/// client that offers more: what fits into a minimal IPv6 packet's worth of
/// path (DNS Flag Day 2020).
pub const EDNS_UDP_SIZE: u16 = 1232;

/// A message's header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Header {
    pub id: u16,
    pub flags: u16,
    pub questions: u16,
    pub answers: u16,
    pub authorities: u16,
    pub additionals: u16,
}

impl Header {
    pub fn parse(msg: &[u8]) -> Option<Header> {
        let field = |i: usize| {
            Some(u16::from_be_bytes(
                msg.get(2 * i..2 * i + 2)?.try_into().ok()?,
            ))
        };
        Some(Header {
            id: field(0)?,
            flags: field(1)?,
            questions: field(2)?,
            answers: field(3)?,
            authorities: field(4)?,
            additionals: field(5)?,
        })
    }

    pub fn is_reply(&self) -> bool {
        self.flags & FLAG_QR != 0
    }

    pub fn opcode(&self) -> u16 {
        (self.flags >> 11) & 0xf
    }
}

/// The first question of a message (right after the header).
#[derive(Clone, Debug, PartialEq, Eq)]
struct Question {
    /// As it was written (printable ASCII, see `read_name_as`).
    name: Vec<u8>,
    qtype: u16,
    class: u16,
    /// Where the question ends.
    end: usize,
}

impl Question {
    fn read(msg: &[u8]) -> Option<Question> {
        let (name, pos) = read_name_as(msg, HEADER_LEN, false)?;
        let field = |at: usize| Some(u16::from_be_bytes(msg.get(at..at + 2)?.try_into().ok()?));
        let question = Question {
            name,
            qtype: field(pos)?,
            class: field(pos + 2)?,
            end: pos + 4,
        };
        // the name written out: compression could only point into the
        // header, which no client does
        let wire = match question.name.len() {
            0 => 1,
            len => len + 2,
        };
        (question.end == HEADER_LEN + wire + 4).then_some(question)
    }
}

/// A record's type and class (or, for OPT, the UDP payload size), and
/// the position after it.
fn read_record(msg: &[u8], pos: usize) -> Option<(u16, u16, usize)> {
    let (_, next) = read_name_as(msg, pos, false)?;
    let field = |at: usize| Some(u16::from_be_bytes(msg.get(at..at + 2)?.try_into().ok()?));
    let rtype = field(next)?;
    let class = field(next + 2)?;
    let len = usize::from(field(next + 8)?);
    let end = next + 10 + len;
    msg.get(..end)?;
    Some((rtype, class, end))
}

/// An application's query, to forward.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Query {
    /// As the application sent it.
    pub msg: Vec<u8>,
    /// The question's name, lowercase, without a trailing dot (empty for
    /// the root), and its type.
    pub name: String,
    pub qtype: u16,
    /// The UDP payload size the client takes, from its EDNS OPT record (if
    /// it sent one; at least 512).
    edns: Option<u16>,
    /// Where the question ends.
    question_end: usize,
}

/// What to do with a message that isn't a query we forward.
#[derive(Debug, PartialEq, Eq)]
pub enum NotForwarded {
    /// Ignore it: not a query (a reply, or too short to tell).
    Drop,
    /// Send the client this error reply.
    Reply(Vec<u8>),
}

impl Query {
    /// An application's query: a standard query with one question,
    /// well-formed to its last record. Others are dropped (what isn't a
    /// query) or get an error (FORMERR, or NOTIMP for other opcodes).
    pub fn parse(msg: &[u8]) -> Result<Query, NotForwarded> {
        let header = Header::parse(msg).ok_or(NotForwarded::Drop)?;
        if header.is_reply() {
            return Err(NotForwarded::Drop);
        }
        if header.opcode() != 0 {
            return Err(NotForwarded::Reply(bare_error(&header, RCODE_NOTIMP)));
        }
        let formerr = || NotForwarded::Reply(bare_error(&header, RCODE_FORMERR));
        if header.questions != 1 {
            return Err(formerr());
        }
        let question = Question::read(msg).ok_or_else(formerr)?;
        let mut pos = question.end;
        let mut edns = None;
        let sections = [header.answers, header.authorities, header.additionals];
        for (section, count) in sections.into_iter().enumerate() {
            for _ in 0..count {
                let (rtype, class, next) = read_record(msg, pos).ok_or_else(formerr)?;
                if section == 2 && rtype == TYPE_OPT {
                    edns = Some(class.max(PLAIN_UDP_SIZE));
                }
                pos = next;
            }
        }
        if pos != msg.len() {
            return Err(formerr());
        }
        // printable ASCII (see `read_name_as`)
        let name = String::from_utf8(question.name.to_ascii_lowercase()).map_err(|_| formerr())?;
        Ok(Query {
            msg: msg.to_vec(),
            name,
            qtype: question.qtype,
            edns,
            question_end: question.end,
        })
    }

    /// The client's ID.
    pub fn id(&self) -> [u8; 2] {
        [self.msg[0], self.msg[1]]
    }

    /// Where the question ends.
    pub fn question_end(&self) -> usize {
        self.question_end
    }

    /// The question's class.
    pub fn class(&self) -> u16 {
        u16::from_be_bytes([
            self.msg[self.question_end - 2],
            self.msg[self.question_end - 1],
        ])
    }

    /// The query to send to a zone's server: the client's, under our `id`.
    pub fn upstream(&self, id: u16) -> Vec<u8> {
        let mut msg = self.msg.clone();
        msg[..2].copy_from_slice(&id.to_be_bytes());
        msg
    }

    /// A zone's server's reply to this query, sent under our `id`: the
    /// reply for the client (with its ID, and the question as it spelled
    /// it), and why to ask elsewhere instead, if so. None if it isn't a
    /// well-formed reply to it (it may be forged, or late).
    pub fn reply(&self, msg: &[u8], id: u16) -> Option<Reply> {
        let header = Header::parse(msg)?;
        if header.id != id || !header.is_reply() || header.opcode() != 0 || header.questions != 1 {
            return None;
        }
        let question = Question::read(msg)?;
        let ours = Question::read(&self.msg)?;
        if !question.name.eq_ignore_ascii_case(&ours.name)
            || (question.qtype, question.class) != (ours.qtype, ours.class)
            || question.end != self.question_end
        {
            return None;
        }
        // a truncated reply's records may be cut short (the client asks
        // again over TCP)
        let referral = match header.flags & FLAG_TC != 0 {
            true => false,
            false => referral(msg, &header, question.end)?,
        };
        let fallback = match header.flags & 0xf {
            RCODE_REFUSED => Some(Fallback::Refused),
            RCODE_SERVFAIL => Some(Fallback::Failed),
            0 if referral => Some(Fallback::Referral),
            _ => None,
        };
        let mut client = msg.to_vec();
        client[..2].copy_from_slice(&self.msg[..2]);
        client[HEADER_LEN..self.question_end]
            .copy_from_slice(&self.msg[HEADER_LEN..self.question_end]);
        Some(Reply {
            msg: client,
            fallback,
        })
    }

    /// The most a UDP reply to this query may hold.
    pub fn udp_size(&self) -> usize {
        usize::from(
            self.edns
                .map_or(PLAIN_UDP_SIZE, |size| size.min(EDNS_UDP_SIZE)),
        )
    }

    /// For a UDP reply that doesn't fit (`udp_size`): an empty one with TC
    /// set, so that the client asks again over TCP.
    pub fn truncated(&self, reply: &[u8]) -> Vec<u8> {
        let flags = Header::parse(reply).map_or(FLAG_RA, |h| h.flags);
        self.header_only(flags | FLAG_QR | FLAG_TC)
    }

    /// An error reply of our own (e.g. SERVFAIL once upstream failed):
    /// the question, and an OPT record if the client sent one.
    pub fn error(&self, rcode: u16) -> Vec<u8> {
        self.header_only(FLAG_QR | FLAG_RA | rcode)
    }

    /// An authoritative reply of our own with these addresses (all of the
    /// question's type), as many as a UDP reply holds: any of them will do.
    /// None: the name exists, but not with this type.
    pub fn addresses(&self, addresses: &[IpAddr], ttl: u32) -> Vec<u8> {
        /// The question's name, by its position (compressed).
        const NAME: [u8; 2] = [0xc0, HEADER_LEN as u8];
        let empty = self.header_only(FLAG_QR | FLAG_AA | FLAG_RA);
        let (head, opt) = empty.split_at(self.question_end);
        let mut msg = head.to_vec();
        let mut count: u16 = 0;
        for address in addresses {
            let (rtype, data) = match address {
                IpAddr::V4(a) => (TYPE_A, a.octets().to_vec()),
                IpAddr::V6(a) => (TYPE_AAAA, a.octets().to_vec()),
            };
            if msg.len() + NAME.len() + 10 + data.len() + opt.len() > self.udp_size() {
                break;
            }
            msg.extend(NAME);
            msg.extend(rtype.to_be_bytes());
            msg.extend(CLASS_IN.to_be_bytes());
            msg.extend(ttl.to_be_bytes());
            msg.extend((data.len() as u16).to_be_bytes());
            msg.extend(data);
            count += 1;
        }
        msg[6..8].copy_from_slice(&count.to_be_bytes());
        msg.extend(opt);
        msg
    }

    /// A reply with `flags` (and the client's RD), the question and,
    /// if the client sent one, an OPT record.
    fn header_only(&self, flags: u16) -> Vec<u8> {
        let edns = self.edns.is_some();
        let rd = u16::from_be_bytes([self.msg[2], self.msg[3]]) & FLAG_RD;
        let mut msg = Vec::with_capacity(self.question_end + 11);
        msg.extend_from_slice(&self.msg[..2]);
        msg.extend_from_slice(&(flags & !FLAG_RD | rd).to_be_bytes());
        msg.extend_from_slice(&[0, 1, 0, 0, 0, 0, 0, u8::from(edns)]);
        msg.extend_from_slice(&self.msg[HEADER_LEN..self.question_end]);
        if edns {
            msg.push(0);
            msg.extend_from_slice(&TYPE_OPT.to_be_bytes());
            msg.extend_from_slice(&EDNS_UDP_SIZE.to_be_bytes());
            msg.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
        }
        msg
    }
}

/// Lower the TTLs of the records in `reply` to `max`, so that the client
/// asks again soon. That covers "no such name" too: it's kept for as long
/// as the SOA record's TTL says at most (RFC 2308). From a record on that
/// isn't well-formed, the reply stays as it is.
pub fn cap_ttls(reply: &mut [u8], max: u32) {
    let Some(header) = Header::parse(reply) else {
        return;
    };
    let mut pos = HEADER_LEN;
    for _ in 0..header.questions {
        let Some((_, next)) = read_name_as(reply, pos, false) else {
            return;
        };
        pos = next + 4;
    }
    let records = [header.answers, header.authorities, header.additionals];
    for _ in 0..records.into_iter().map(u32::from).sum() {
        let Some((_, name_end)) = read_name_as(reply, pos, false) else {
            return;
        };
        let Some((rtype, _, next)) = read_record(reply, pos) else {
            return;
        };
        // after the type and class; OPT has flags there
        if rtype != TYPE_OPT
            && let Some(ttl) = reply
                .get_mut(name_end + 4..)
                .and_then(|r| r.first_chunk_mut::<4>())
        {
            *ttl = u32::from_be_bytes(*ttl).min(max).to_be_bytes();
        }
        pos = next;
    }
}

/// Whether a reply (well-formed, or None) is a referral: not
/// authoritative, no answer, and NS records in the authority section.
fn referral(msg: &[u8], header: &Header, question_end: usize) -> Option<bool> {
    let mut pos = question_end;
    let mut delegates = false;
    let sections = [header.answers, header.authorities, header.additionals];
    for (section, count) in sections.into_iter().enumerate() {
        for _ in 0..count {
            let (rtype, class, next) = read_record(msg, pos)?;
            delegates |= section == 1 && rtype == TYPE_NS && class == CLASS_IN;
            pos = next;
        }
    }
    Some(header.flags & FLAG_AA == 0 && header.answers == 0 && delegates)
}

/// A zone's server's reply, for the client.
#[derive(Debug, PartialEq, Eq)]
pub struct Reply {
    /// The reply with the client's ID and question.
    pub msg: Vec<u8>,
    /// Why to ask elsewhere instead, if so.
    pub fallback: Option<Fallback>,
}

/// Why a zone's server didn't answer: it doesn't know the name, as far as
/// we can tell.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fallback {
    /// REFUSED: not a zone it serves.
    Refused,
    /// SERVFAIL.
    Failed,
    /// It sent us to the name's servers elsewhere: not authoritative, no
    /// answer, and NS records for the name (a public name a private server
    /// doesn't have, in a split horizon).
    Referral,
}

/// A header-only error reply, to a query whose question we can't use.
fn bare_error(query: &Header, rcode: u16) -> Vec<u8> {
    let opcode = query.flags & 0x7800;
    let flags = FLAG_QR | opcode | query.flags & FLAG_RD | FLAG_RA | rcode;
    let mut msg = Vec::with_capacity(HEADER_LEN);
    msg.extend_from_slice(&query.id.to_be_bytes());
    msg.extend_from_slice(&flags.to_be_bytes());
    msg.extend_from_slice(&[0; 8]);
    msg
}

#[cfg(test)]
pub mod tests {
    use super::*;

    /// A query for `name` (type A), with an OPT record offering `edns`.
    pub fn query(id: u16, name: &str, edns: Option<u16>) -> Vec<u8> {
        let mut msg = id.to_be_bytes().to_vec();
        msg.extend_from_slice(&[0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, u8::from(edns.is_some())]);
        for label in name.split('.').filter(|l| !l.is_empty()) {
            msg.push(label.len() as u8);
            msg.extend_from_slice(label.as_bytes());
        }
        msg.extend_from_slice(&[0, 0, 1, 0, 1]);
        if let Some(size) = edns {
            msg.extend_from_slice(&[0, 0, 41]);
            msg.extend_from_slice(&size.to_be_bytes());
            msg.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
        }
        msg
    }

    #[test]
    fn parses_queries() {
        let q = Query::parse(&query(7, "Example.com", Some(4096))).unwrap();
        assert_eq!((q.id(), q.udp_size()), ([0, 7], 1232));
        let q = Query::parse(&query(7, "example.com", Some(100))).unwrap();
        assert_eq!(q.udp_size(), 512);
        let q = Query::parse(&query(7, "example.com", None)).unwrap();
        assert_eq!(q.udp_size(), 512);
        // the root
        assert!(Query::parse(&query(7, "", None)).is_ok());
    }

    #[test]
    fn caps_ttls() {
        // NXDOMAIN with a SOA record (a day), a record below the cap, and OPT
        let mut reply = query(7, "laptop.internal", None);
        reply[2] |= 0x80;
        reply[3] = 0x83;
        reply[9] = 2;
        reply[11] = 1;
        let ttls = |soa: u32| {
            let mut msg = reply.clone();
            for (rtype, ttl) in [(6, soa), (1, 5), (TYPE_OPT as u8, 0x8000)] {
                msg.extend([0, 0, rtype, 0, 1]);
                msg.extend(ttl.to_be_bytes());
                msg.extend([0, 2, 1, 2]);
            }
            msg
        };
        let mut msg = ttls(86400);
        cap_ttls(&mut msg, 10);
        assert_eq!(msg, ttls(10));
        // cut short: up to there
        let mut msg = ttls(86400);
        msg.pop();
        cap_ttls(&mut msg, 10);
        assert_eq!(msg, ttls(10)[..msg.len()]);
        cap_ttls(&mut [0; 5], 10);
    }

    #[test]
    fn rejects_what_isnt_a_query() {
        assert_eq!(Query::parse(&[1, 2, 3]), Err(NotForwarded::Drop));
        let mut reply = query(7, "example.com", None);
        reply[2] |= 0x80;
        assert_eq!(Query::parse(&reply), Err(NotForwarded::Drop));
        // another opcode (NOTIFY)
        let mut notify = query(7, "example.com", None);
        notify[2] |= 4 << 3;
        let Err(NotForwarded::Reply(error)) = Query::parse(&notify) else {
            panic!("NOTIFY isn't answered");
        };
        assert_eq!(error, [0, 7, 0xa1, 0x84, 0, 0, 0, 0, 0, 0, 0, 0]);
        // two questions, a record cut short, trailing bytes
        let mut two = query(7, "example.com", None);
        two[5] = 2;
        let mut short = query(7, "example.com", Some(1232));
        short.pop();
        let mut trailing = query(7, "example.com", None);
        trailing.push(0);
        for msg in [two, short, trailing] {
            let Err(NotForwarded::Reply(error)) = Query::parse(&msg) else {
                panic!("not FORMERR");
            };
            assert_eq!(error, [0, 7, 0x81, 0x81, 0, 0, 0, 0, 0, 0, 0, 0]);
        }
        // a compressed question
        let mut compressed = query(7, "", None);
        compressed[HEADER_LEN] = 0xc0;
        compressed.insert(HEADER_LEN + 1, 0);
        assert!(matches!(
            Query::parse(&compressed),
            Err(NotForwarded::Reply(_))
        ));
    }

    /// A reply to `q` (under `id`) with `flags` and these sections, each
    /// record as (type, data), owned by the root.
    fn server_reply(q: &[u8], id: u16, flags: u16, sections: [&[(u16, &[u8])]; 3]) -> Vec<u8> {
        let question = Question::read(q).unwrap();
        let mut msg = id.to_be_bytes().to_vec();
        msg.extend_from_slice(&flags.to_be_bytes());
        msg.extend_from_slice(&[0, 1]);
        for section in sections {
            msg.extend_from_slice(&(section.len() as u16).to_be_bytes());
        }
        msg.extend_from_slice(&q[HEADER_LEN..question.end]);
        for section in sections {
            for (rtype, data) in section {
                msg.push(0);
                msg.extend_from_slice(&rtype.to_be_bytes());
                msg.extend_from_slice(&[0, 1, 0, 0, 0, 60]);
                msg.extend_from_slice(&(data.len() as u16).to_be_bytes());
                msg.extend_from_slice(data);
            }
        }
        msg
    }

    #[test]
    fn classifies_server_replies() {
        let msg = query(0x1234, "Host.Corp.Example", None);
        let q = Query::parse(&msg).unwrap();
        assert_eq!((q.name.as_str(), q.qtype), ("host.corp.example", 1));
        let up = q.upstream(0x4242);
        assert_eq!(&up[..2], &[0x42, 0x42]);
        assert_eq!(up[2..], msg[2..]);
        let a: &[(u16, &[u8])] = &[(1, &[192, 0, 2, 1])];
        let ns: &[(u16, &[u8])] = &[(2, &[0])];
        let answer = server_reply(&up, 0x4242, 0x8580, [a, &[], &[]]);
        let reply = q.reply(&answer, 0x4242).unwrap();
        assert_eq!(reply.fallback, None);
        // the client's ID and spelling
        assert_eq!(&reply.msg[..2], &[0x12, 0x34]);
        assert_eq!(
            reply.msg[HEADER_LEN..q.question_end],
            msg[HEADER_LEN..q.question_end]
        );
        // another ID, or not a reply: not ours
        assert!(q.reply(&answer, 0x4243).is_none());
        assert!(q.reply(&up, 0x4242).is_none());
        // another question
        let other = query(0x4242, "other.corp.example", None);
        assert!(
            q.reply(&server_reply(&other, 0x4242, 0x8180, [a, &[], &[]]), 0x4242)
                .is_none()
        );
        // the server doesn't know the name
        let refused = server_reply(&up, 0x4242, 0x8185, [&[], &[], &[]]);
        assert_eq!(
            q.reply(&refused, 0x4242).unwrap().fallback,
            Some(Fallback::Refused)
        );
        let failed = server_reply(&up, 0x4242, 0x8182, [&[], &[], &[]]);
        assert_eq!(
            q.reply(&failed, 0x4242).unwrap().fallback,
            Some(Fallback::Failed)
        );
        let referral = server_reply(&up, 0x4242, 0x8180, [&[], ns, &[]]);
        assert_eq!(
            q.reply(&referral, 0x4242).unwrap().fallback,
            Some(Fallback::Referral)
        );
        // authoritative, or NXDOMAIN, or truncated: an answer
        for flags in [0x8580, 0x8183, 0x8380] {
            let r = server_reply(&up, 0x4242, flags, [&[], ns, &[]]);
            assert_eq!(q.reply(&r, 0x4242).unwrap().fallback, None, "{flags:#x}");
        }
        // broken records: not a reply
        let mut broken = referral.clone();
        broken.pop();
        assert!(q.reply(&broken, 0x4242).is_none());
    }

    #[test]
    fn errors_keep_the_question() {
        let msg = query(0x1234, "Example.com", Some(4096));
        let q = Query::parse(&msg).unwrap();
        let error = q.error(RCODE_SERVFAIL);
        let header = Header::parse(&error).unwrap();
        assert_eq!(header.id, 0x1234);
        assert_eq!(header.flags, FLAG_QR | FLAG_RD | FLAG_RA | RCODE_SERVFAIL);
        assert_eq!(
            (header.questions, header.answers, header.additionals),
            (1, 0, 1)
        );
        // the question as it was, then our OPT record
        assert_eq!(
            &error[HEADER_LEN..msg.len() - 11],
            &msg[HEADER_LEN..msg.len() - 11]
        );
        assert_eq!(error.len(), msg.len());
        assert_eq!(
            &error[error.len() - 8..error.len() - 6],
            &1232u16.to_be_bytes()
        );
        // without EDNS: no OPT record
        let q = Query::parse(&query(1, "example.com", None)).unwrap();
        assert_eq!(
            Header::parse(&q.error(RCODE_SERVFAIL)).unwrap().additionals,
            0
        );
        // truncated: the upstream reply's flags, and TC
        let mut reply = q.error(0);
        reply[3] |= 0x20; // AD
        let truncated = Header::parse(&q.truncated(&reply)).unwrap();
        assert_eq!(
            truncated.flags,
            FLAG_QR | FLAG_TC | FLAG_RD | FLAG_RA | 0x20
        );
    }
}
