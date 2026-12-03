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

The symmetric AEAD is negotiated per tunnel during the handshake (currently ChaCha20-Poly1305 or
AES-256-GCM). The 12-byte AEAD nonce is 4 zero bytes followed by the counter. The 16-byte header
(bytes 0..16) is passed as associated data, so the reserved bytes are authenticated as well.

The counter is unique per tunnel direction. Senders start it at 0 and increase it monotonically.
Packets may still arrive out of order, because senders encrypt in parallel and the network
reorders. The receiver uses the counter to drop replayed packets. No counter value may be reused.
The ciphertext of a single data packet must not exceed 64 KiB.

### Key Ratchet

The key used for a packet is determined by its counter. Counters are grouped into epochs of
2^24 packets:

```
epoch = counter >> 24
K_0   = initial key from the handshake
K_i+1 = HKDF-Expand(K_i, "weft ratchet")
```

Packets with counter `c` are encrypted with `K_(c >> 24)`. No coordination between the peers
is needed: the sender switches keys exactly at the epoch boundary, and the receiver takes the
epoch from the (authenticated) counter.

The epoch size bounds how much data is encrypted under a single key. With at most 64 KiB
(2^12 AES blocks) per packet, an epoch is at most 2^36 blocks, which keeps AES-GCM's
confidentiality bound at 2^-57 or below. ChaCha20-Poly1305 does not need this, but uses the
same ratchet for simplicity.

The receiver keeps the keys for epochs `e - 1`, `e` and `e + 1`, where `e` is its current epoch,
and drops any packet from another epoch before doing any cryptographic work. It moves `e` forward
only after a packet from epoch `e + 1` authenticated successfully, and then deletes the key for
the oldest epoch. Old keys can't be derived from newer ones, so deleting them gives forward
secrecy within a tunnel. The ratchet does not provide post-compromise security: anyone who
learns `K_i` can derive all later keys. That requires a new handshake.

The tunnel ID identifies which tunnel (and therefore which key) a packet belongs to. Each peer
assigns its own local tunnel IDs, and a sender always uses the receiver's ID, so the two
directions of a tunnel carry different IDs. How tunnel IDs are allocated is
implementation-dependent.

The payload is the interesting portion. The most signficant nibble of the first byte is the inner
packet type. If the most significant bit of that is `0`, this is a true data packet. What follows
is a normal IP packet. The inner packet type takes the place of the IP version, so the latter has
to be reconstructed from the inner packet type.

The inner packet type for data looks like this:

```
0 c v 0
```

`c` indicates that the IP header is compressed. Specifically, this means that the source and
destination addresses are elided, and must be inferred from the tunnel endpoints. That is only
possible when not using external routes.

`v` indicates the IP version in use. `0` indicates IPv4, while `1` indicates IPv6.

If the most significant bit of the inner packet type is `1`, we have a different kind of inner
packet.

`1000` (16) indicates that the packet is a control message. In this case, the inner packet type
byte is followed immediately by a CBOR-encoded payload, described in the next section.

`1001` (17) indicates that the packet should be relayed elsewhere. What follows is the 15
byte mesh address of the peer that should be relayed to, and then finally another packet, which
again starts with its outer packet type byte.

`1002` (18) indicates that the packet was relayed. It's followed by a 15 byte mesh address of the
peer that should be relayed to, and then finally the real packet that is being relayed, which again
starts with its outer packet type byte.

Both of these use a compressed IPv6 mesh address, eliding the first byte. This restricts possible
mesh addresses to the `fd00::/8` ULA space.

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
