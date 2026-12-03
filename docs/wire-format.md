# Weft Wire Format

This document describes how Weft encodes all packets it sends. When alignment and compactness
matters (i.e., the hot path), packets use binary packing. For everything else, Weft uses CBOR
to serialize data.

## Outer Packet Type

The first byte of any packet is the outer packet type:

- HANDSHAKE (1)
- DATA (3)

The value 2 was used by an earlier version of the handshake and is unused. Packets with any other
value are dropped.

## Handshake Packets

Handshake packets carry the three messages of a handshake between two peers. They are not
encrypted. Because handshake messages can be large (post-quantum public keys, ciphertexts and
signatures), they are sent through a small reliable transport, described here. The contents of
the three messages are specified separately (TODO: handshake redesign).

All integers are little-endian. Every handshake packet starts with this header:

| Offset | Size | Field                                                       |
|--------|------|-------------------------------------------------------------|
| 0      | 1    | Outer packet type (`HANDSHAKE`)                             |
| 1      | 1    | Kind: `FRAGMENT` (0), `ACK` (1), `COOKIE` (2)               |
| 2      | 1    | Message number: 1, 2 or 3                                   |
| 3      | 1    | Reserved, must be zero                                      |
| 4      | 8    | Handshake ID                                                |
| 12     | 8    | Responder ID                                                |
| 20     | 16   | Cookie                                                      |

The handshake ID is chosen randomly by the initiator, and identifies the handshake on both sides.
Since it can't be guessed, it also keeps off-path attackers from injecting packets into a
handshake. The handshake's security doesn't depend on it: a successful guess can only make a
handshake fail.

The responder ID is chosen randomly by the responder, and sent in all of its packets. The
initiator sets it to zero until it received any packet from the responder, and then echoes it in
all of its packets. It proves that the initiator really receives packets at its address (see
Amplification Limit).

The cookie is zero, unless the responder demanded one (see Cookies).

### Fragments

Each message is split into fragments, which are sent as packets of kind `FRAGMENT`:

| Offset | Size  | Field                                     |
|--------|-------|-------------------------------------------|
| 36     | 2     | Fragment index (0-based)                  |
| 38     | 2     | Fragment count                            |
| 40     | ≤1192 | Fragment payload                          |

All fragments of a message except the last one carry exactly 1192 bytes of payload, so that every
fragment fits into 1232 bytes of UDP payload, the minimum guaranteed by IPv6. The fragment count
must be the same in all fragments of a message. Implementations may limit the size of messages
they accept (by default 1 MiB).

### Acknowledgements

The receiver of a message acknowledges the fragments it has received with packets of kind `ACK`:

| Offset | Size | Field                                                         |
|--------|------|---------------------------------------------------------------|
| 36     | 2    | Fragment count of the acknowledged message                    |
| 38     | n    | Bitmap of received fragments, n = ceil(count / 8) bytes       |

Bit `i % 8` of byte `i / 8` of the bitmap is set if fragment `i` was received. The message
number in the header is the number of the acknowledged message.

A message is also acknowledged implicitly by any fragment of the reply: a fragment of message 2
acknowledges message 1, and a fragment of message 3 acknowledges message 2. Message 3 is
acknowledged explicitly; the initiator also treats the first authenticated data packet from the
responder as an acknowledgement.

### Sending and Retransmission

The sender sends all fragments of a message at once, and keeps it until it is fully acknowledged.
When it receives an acknowledgement with missing fragments, it retransmits those immediately.
If a message isn't fully acknowledged within the retransmission timeout, all fragments that
weren't acknowledged yet are retransmitted, and the timeout is doubled.

The receiver sends an acknowledgement once a message is incomplete and no new fragment of it has
arrived for a short time (recommended: 10 ms). When it receives fragments of a message it has
already completed, it acknowledges that message in full again.

Recommended timers: an initial retransmission timeout of 500 ms; after the first reply, twice
the measured round trip time (at least 50 ms); doubled on every timeout, up to 4 s, and reset
whenever an acknowledgement shows progress. A handshake is abandoned after 30 s.

### Amplification Limit

Until the initiator has proven its address, the responder sends at most three times as many bytes
for a handshake as it has received for it, including retransmissions. The initiator proves its
address with any packet containing the correct responder ID. The responder ignores
acknowledgements for message 2 without the correct responder ID, so that an attacker spoofing the
initiator's address can't trigger retransmissions.

### Cookies

A responder under load (for example, with too many incomplete handshakes) may refuse to store
fragments of message 1, and instead reply with a packet of kind `COOKIE`. It consists only of
the header, with the cookie in the cookie field, message number 1, and a zero responder ID (the
responder keeps no state for the handshake yet).

The initiator then sends message 1 again, with the cookie in the header of every fragment. The
responder checks the cookie without keeping any state; how it computes cookies is up to the
implementation, but they must be bound to the initiator's address and the handshake ID, and
expire after a few minutes. A cookie costs one round trip, so responders should only demand them
under load.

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
