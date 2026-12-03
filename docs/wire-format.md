# Weft Wire Format

This document describes how Weft encodes all packets it sends. When alignment and compactness
matters (i.e., the hot path), packets use binary packing. For everything else, Weft uses CBOR
to serialize data.

## Outer Packet Type

The first byte of any packet is the outer packet type. It has three possible values:

- INITIATE (1)
- RESPOND (2)
- DATA (3)

## Handshake Packets

Handshake packets are packets with the outer packet type `INITIATE` or `RESPOND`, and are used
for establishing a tunnel between the peers. In contrast to all other packets, both of these packet
types are not encrypted. Immediately after the packet identifier byte, these packets contain a
CBOR-encoded payload.

Initiate payload:

```
handshake_id: u128,       // 16-byte random ID for this handshake
tunnel_id: u32,           // the tunnel ID on the initiator side
timestamp: SystemTime,
kem_public_key: Vec<u8>,
certificate: Vec<u8>,
```

Respond Payload:

```
handshake_id: u128,       // 16-byte random ID for this handshake
tunnel_id: u32,           // the tunnel ID on the responder side
kem_ciphertext: Vec<u8>,
certificate: Vec<u8>,
```

## Data Packets

Data packets are packets with the outer packet type `DATA`, and are transmitted across an open
tunnel. They can have different types internally, but that is not visible from the outside. The
format of all data packets is this (all integers little-endian):

| Offset | Size | Field                                 |
|--------|------|---------------------------------------|
| 0      | 1    | Outer packet type (`DATA`)            |
| 1      | 3    | Reserved, must be zero                |
| 4      | 4    | Tunnel ID (receiver's local ID)       |
| 8      | 8    | Counter (u64)                         |
| 16     | n    | Payload (encrypted)                   |
| 16 + n | 16   | Authentication tag                    |

That makes 32 bytes of overhead on top of UDP. The ciphertext starts at a 16-byte aligned offset.

The symmetric AEAD is negotiated per tunnel during the handshake. Currently, this is always
ChaCha20-Poly1305; AES-256-GCM may be added later. The 12-byte AEAD nonce is 4 zero bytes
followed by the counter. The 16-byte header (bytes 0..16) is passed as associated data, so the
reserved bytes are authenticated as well.

The counter is unique per tunnel direction. Senders start it at 0 and increase it monotonically.
Packets may still arrive out of order, because senders encrypt in parallel and the network
reorders. The receiver uses the counter to drop replayed packets. No counter value may be reused.
The ciphertext of a single data packet must not exceed 64 KiB.

The tunnel ID identifies which tunnel (and therefore which key) a packet belongs to. Each peer
assigns its own local tunnel IDs, and a sender always uses the receiver's ID, so the two
directions of a tunnel carry different IDs. How tunnel IDs are allocated is
implementation-dependent.

### Key Limits

Each tunnel uses a single key per direction for its whole lifetime. Rekeying always means a new
handshake, which establishes a new tunnel alongside the old one (make-before-break). Besides
time-based rekeying, each AEAD imposes limits on how much a single key may be used:

- Encryption: the sender must not exceed the AEAD's limit for the data encrypted under a key.
  For ChaCha20-Poly1305 there is no practical limit beyond the 64-bit counter. For AES-256-GCM
  (if added), the limit is 2^36 AES blocks per key, which keeps the confidentiality bound at
  2^-57. Since the ciphertext of a data packet is at most 64 KiB, a sender can enforce this
  exactly through the counter, by deriving a packet limit from the largest packets it sends.
- Decryption: the receiver counts packets that fail authentication. Once the AEAD's limit
  is reached (2^36 for ChaCha20-Poly1305, 2^52 for AES-256-GCM), the key must not be used anymore.

Implementations should start a new handshake well before a limit is reached, and must stop
using the key once it is reached.

### Payload

The decrypted payload is either an IP packet or an internal message. They are distinguished by the
most significant nibble of the first byte, which for IP packets is the IP version. All other
values are used for internal messages:

| High nibble | Meaning                                                              |
|-------------|----------------------------------------------------------------------|
| `4`         | IPv4 packet, unmodified                                              |
| `6`         | IPv6 packet, unmodified                                              |
| `1`         | Control message: the first byte is `0x10`, followed by a CBOR payload |
| `0`         | Reserved for IPv6 packets with compressed headers                    |
| `2`, `3`    | Reserved for relaying                                                |

All other values are invalid, and such packets are dropped. For control messages, the low nibble
of the first byte must be zero.

The receiver must check that the source address of an IP packet is allowed for the tunnel it
arrived on (currently only the peer's overlay address), and drop it otherwise. Without this
check, a peer could inject packets with arbitrary source addresses.

## Control Messages

Control messages are those messages sent over an established tunnel (meaning they are encrypted)
and indistinguishable from other data packets, but are used for tunnel control purposes:

- Lighthouse Ping: A node sends its current information to the lighthouse, so the lighthouse knows
  where to find it
- Lighthouse Query: A node queries information about another node from the lighthouse
- Lighthouse Response: The lighthouse responds to a query with information about another node
- Keepalive: Kind of, just an empty packet?

They are encoded with CBOR, using the following schema:

```
pub enum ControlMessage {
    #[serde(rename = "lighthouse-ping")]
    LighthousePing,
    #[serde(rename = "lighthouse-query")]
    LighthouseQuery { overlay_ip: Ipv6Addr },
    #[serde(rename = "lighthouse-response")]
    LighthouseResponse {
        overlay_ip: Ipv6Addr,
        addrs: Vec<SocketAddr>,
    },
}
```
