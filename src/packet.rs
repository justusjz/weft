pub const OUTER_PACKET_TYPE_INITIATE: u8 = 1;
pub const OUTER_PACKET_TYPE_RESPOND: u8 = 2;
pub const OUTER_PACKET_TYPE_DATA: u8 = 3;
pub const OUTER_PACKET_TYPE_READY: u8 = 4;

/// Only the latter 4 bits of the first byte indicate
/// the outer packet type. This mask can be used to
/// retrieve those bits.
pub const MASK_OUTER_PACKET_TYPE: u8 = 0x0f;

pub const INNER_PACKET_TYPE_DATA: u8 = 0;
pub const INNER_PACKET_TYPE_PING: u8 = 16;
pub const INNER_PACKET_TYPE_QUERY: u8 = 32;
pub const INNER_PACKET_TYPE_RESPONSE: u8 = 48;

/// Only the first 4 bits of the first byte indicate
/// the inner packet type. This mask can be used to
/// retrieve those bits.
///
/// Do not shift the bits afterwards. All `INNER_PACKET_TYPE_*`
/// constants are already placed correctly inside the byte.
pub const MASK_INNER_PACKET_TYPE: u8 = 0xf0;
