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

Data packets are packets are packets with the outer packet type `DATA`, and are transmitted across
an open tunnel. They can have different types internally, but that is not visible from the outside.
The format of all data packets is this:

- Packet Identifier (1 byte)
- Tunnel ID (3 bytes)
- Counter (4 bytes)
- Payload (encrypted, arbitrarily long)
- Authentication Tag (16 bytes)

The counter is used as the nonce for ChaCha20Poly1305, which produces the encrypted payload and the
authentication tag. Additionally, it's used for dropping replayed packets. The tunnel ID is used to
identify which key should be used. It does not need to be the same for both peers, so each
direction has its own tunnel ID. How tunnel IDs are computed is implementation-dependent.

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
