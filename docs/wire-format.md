# Weft Wire Format and Protocol

This document specifies Weft's protocol: how all packets are encoded, and how peers behave, from
handshakes and tunnels to lighthouses and relays. Where alignment and compactness matter (data
packets and the handshake transport), packets use binary layouts; everything else is CBOR.
A CBOR value must span exactly the bytes it is decoded from: trailing bytes after it make the
whole message (or certificate) malformed.
Recommended values (timers, limits) are those of the implementation. How to configure a node is
described in [configuration.md](configuration.md).

## Outer Packet Type

The first byte of any packet is the outer packet type:

- HANDSHAKE (1)
- DATA (3)
- PUNCH (4): hole punching (see Lighthouses); the rest of the packet is ignored, and receivers
  drop it

The value 2 was used by an earlier version of the handshake and is unused. Packets with any other
value are dropped.

## Handshake Packets

Handshake packets carry the three messages of a handshake between two peers. They are not
encrypted. Because handshake messages can be large (post-quantum public keys, ciphertexts and
signatures), they are sent through a small reliable transport, described here. The contents of
the three messages are specified in the next section.

All integers are little-endian. Every handshake packet starts with this header:

| Offset | Size | Field                                                       |
|--------|------|-------------------------------------------------------------|
| 0      | 1    | Outer packet type (`HANDSHAKE`)                             |
| 1      | 1    | Kind: `FRAGMENT` (0), `ACK` (1), `COOKIE` (2), `REJECT` (3) |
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

### Endpoints

A peer may have several candidate endpoints (from the configuration or a lighthouse), most of
which may not work. The initiator sends message 1 to all of them at once, with the same handshake
ID, and from the first packet that comes back on, only uses the endpoint it came from. A responder
answers a handshake ID only at the endpoint its first packet came from.

Both sides send packets to a peer from the local address that the peer's packets arrive at, not
from whatever address the routing table would choose. Otherwise, a host with several addresses
answers from an address the peer (or a NAT or firewall in front of it) doesn't expect.

Message 1 names the overlay address the initiator wants to reach, so another node behind a stale
address rejects it right away (reason 4). A rejection that arrives before any other packet of the
handshake just removes that candidate; the handshake continues with the others. If the chosen
endpoint turns out to be wrong later (a rejection after all, or a message 2 that fails
verification), the initiator starts a new handshake with the remaining candidates. Neither changes
any parameters of the handshake, so it is no downgrade.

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

### Responder Limits

Anyone can send message 1, and each one costs the responder memory for its fragments (up to the
message size limit), and once complete, an encapsulation and a signature: the certificate in
message 1 can be any public one, since the initiator only signs in message 3. So a responder
limits incomplete handshakes (recommended values in parentheses):

- In total (4096), whoever sends. New handshakes beyond that are dropped until others complete
  or give up.
- By the memory reserved for messages that are still being received, across all handshakes
  (64 MiB). A message 1 whose first fragment would exceed that is dropped. Honest messages 1 are
  a few KB (about 25 KB with the conservative algorithms), so this only bites messages that
  announce many fragments.
- Under load, i.e. while it demands cookies (from 1024), per source (16): an IPv4 address, or an
  IPv6 /64, since that is what a single host typically gets. The cookie proves the address, so
  this limits real senders. Not without load, since many honest nodes behind one NAT may
  connect at once.

Dropped fragments get no answer; the initiator's retransmissions get in once there is room. An
attacker with many addresses can still fill the total limits and delay other handshakes, but
memory stays bounded. Work is only bounded by the rate at which handshakes give up: with 4096
handshakes per 30 s, up to about 136 signatures per second. That is cheap with ML-DSA, but with
SLH-DSA signing keys (several milliseconds per signature), such an attacker can keep a
responder's handshake processing busy.

### Relayed Handshakes

Cookies prove nothing for handshakes through a relay (see Relays): the relay's tunnel already
authenticates where the datagrams come from. Instead, the responder knows the sender: relays only
deliver for senders they have a tunnel with, i.e. certified nodes, and the responder only accepts
datagrams from relays it trusts. So it limits incomplete handshakes through relays per sender the
relay names (recommended: 4; a peer needs one at a time, two when a rekey and a reconnect
overlap), and per relay (recommended: 64), because a relay can make up senders. Fragments of new
handshakes beyond that are dropped without an answer; the initiator's retransmissions get in once
a handshake completes or gives up.

That bounds what a certified node can make a responder do through a relay. Without the limits,
it could send message 1 with any public certificate (the initiator only signs in message 3), and
make the responder encapsulate and sign for each one, which is expensive with the conservative
algorithms. The responder also checks that the certificate's address matches the sender the
relay names before it verifies the certificate's signature, so mismatches cost almost nothing.

### Rejections

A responder that won't continue a handshake after message 1 (see Handshake) may reply with a
packet of kind `REJECT`: the header with message number 1 and a zero responder ID, followed by a
single reason byte:

- 1: unknown handshake version
- 2: KEM suite not accepted
- 3: certificate rejected (expired, unknown CA, or not allowed by policy)
- 4: not the requested peer (`responder` in message 1 isn't the responder's overlay address)
- 5: timestamp too far in the future (the initiator's clock is ahead of the responder's)

Rejections are not authenticated. The initiator only uses them to abort early and to log the
reason; it must never react to one by retrying with a different suite or other parameters, since
an attacker could forge rejections to force a downgrade.

## Handshake

The handshake establishes a tunnel between two peers: it authenticates both through their
certificates, and derives one key per direction from a fresh, ephemeral key exchange. It consists
of three messages, carried by the transport described above:

```
1. I → R: version, KEM suite, offered AEADs, ephemeral public key, I's certificate, ...
2. R → I: chosen AEAD, KEM ciphertext, R's certificate, R's signature over the transcript
3. I → R: I's signature over the full transcript
```

The initiator signs last, over everything the responder contributed, so replaying messages is
useless. Both sides can send data after one and a half round trips: the initiator once it sent
message 3, the responder once it verified it.

### Algorithms

All algorithms are identified by 16-bit numbers, in three separate registries.

KEM suites define the key exchange: an ordered list of component KEMs, and the hash function
used for transcripts and key derivation. The ephemeral public key is the concatenation of the
components' public keys, the ciphertext the concatenation of their ciphertexts, both in the
suite's order; all components have fixed lengths.

| ID | Components                  | Hash    |
|----|-----------------------------|---------|
| 1  | ML-KEM-768, X25519          | SHA-256 |
| 2  | eFrodoKEM-976-SHAKE, P-384  | SHA-384 |

Suite 1 is the default. Suite 2 is the conservative choice: it relies on unstructured LWE and on
an elliptic curve larger than 256 bits, at the cost of larger messages (public key 15,729 bytes,
ciphertext 15,841 bytes) and some milliseconds of CPU time per handshake.

For the elliptic curve components (X25519, P-384), the "public key" is the initiator's ephemeral
public value, the "ciphertext" the responder's ephemeral public value, and the shared secret the
result of the Diffie-Hellman operation. An all-zero X25519 result must be rejected. P-384 points
are encoded uncompressed (97 bytes, `0x04 || x || y`), must be valid points on the curve, and
the shared secret is the 48-byte x-coordinate.

eFrodoKEM is the ephemeral variant of FrodoKEM (ISO/IEC 18033-2:2006/Amd 2:2026), without the
salt. It is only secure if a key pair is used for a single decapsulation: an ephemeral key pair
must never be reused for another handshake, and is deleted after the handshake. Since the
initiator only decapsulates a ciphertext after verifying the responder's signature (see
Processing), an attacker can't obtain decapsulations of ciphertexts it crafted.

Signature algorithms are bound to the public key they belong to; signatures themselves carry no
algorithm identifier. Composite algorithms concatenate keys and signatures in the order given, and
a signature is only valid if all components verify.

| ID | Algorithm                                    | Public key | Signature    |
|----|----------------------------------------------|------------|--------------|
| 1  | ML-DSA-44 and Ed25519                        | 1344 bytes | 2484 bytes   |
| 2  | SLH-DSA-SHA2-128f and ECDSA-P-384-SHA-384    | 129 bytes  | 17,184 bytes |
| 3  | SLH-DSA-SHA2-128s and ECDSA-P-384-SHA-384    | 129 bytes  | 7952 bytes   |

Algorithm 1 is the default. Algorithm 2 is the conservative choice for peers: its security rests
on hash functions alone, with ECDSA as a hedge against implementation errors. Signing takes
roughly 5 to 20 ms on a desktop CPU, depending on SHA-2 hardware support. Algorithm 3 is intended
for CAs: its signatures are smaller, but signing takes hundreds of milliseconds, which is only
acceptable for issuing certificates.

SLH-DSA is used in its pure form (FIPS 205, not HashSLH-DSA) with an empty context string.
ECDSA public keys are uncompressed points (97 bytes); signatures are the fixed-length `r || s`
(96 bytes), not DER.

AEADs for data packets:

| ID | Algorithm                     |
|----|-------------------------------|
| 1  | ChaCha20-Poly1305 (mandatory) |
| 2  | AES-256-GCM                   |

Every node supports ChaCha20-Poly1305, and offers and accepts it in every handshake, so any two
nodes can always build a tunnel. AES-256-GCM is much faster on CPUs with AES instructions, but
slower without them, and then usually not constant-time: nodes should only offer and accept it
with hardware support. Weft refuses to start if it is configured without.

All signatures cover a context string followed by the signed data, so that a signature made for
one purpose can never be valid for another. The context strings are given below, and are used
without a terminating zero byte.

### Certificates

A certificate binds a public key to an overlay address and a set of groups, and is signed by a
certificate authority (CA). It is CBOR-encoded; all binary values are byte strings (major type
2), never arrays.

```
Certificate {
    tbs: bstr,                  // the CBOR-encoded TBS, exactly as signed
    signature: bstr,            // the CA's signature
}
TBS {
    version: 1,
    name: text,                 // human-readable
    address: bstr(16),          // the peer's overlay IPv6 address
    groups: [text],
    not_before: uint,           // Unix seconds
    not_after: uint,            // Unix seconds
    public_key: { algorithm: uint, key: bstr },
    issuer: bstr(32),           // fingerprint of the CA's key
}
```

The signature covers `"weft certificate v1" || tbs`. A peer only accepts a certificate with a
version it knows; security-relevant changes to the format require a new version.

CAs are not certificates: a CA is a trust anchor, configured locally on every peer, consisting of
a signature algorithm, a public key, and optionally a name and an expiry time for planned
rotation. Several CAs can be trusted at the same time. A CA's fingerprint is
`SHA-256(algorithm as 2 bytes little-endian || key)`. It only serves to find the right CA; the
certificate's security rests on the signature check against that CA's key.

A certificate is valid if its version is known, the current time is within its validity period,
neither the certificate nor its key is blocked (see below), its issuer is a configured CA (whose
optional expiry hasn't passed), and the signature verifies with that CA's key.

#### Blocklist

Every peer has a local blocklist of certificates and keys that it doesn't trust, even though a
CA signed them, e.g. because a key leaked. It is configured like the CAs; nothing about it goes
over the wire. Entries are hashes:

- A certificate's ID is `SHA-256(tbs)`, over the exact TBS bytes. Not the whole certificate:
  signing is randomized, so the CA (or anyone else, if the signature scheme isn't strongly
  unforgeable) can make further valid signatures over the same TBS, and each would give the
  whole certificate a new hash. A TBS can't be changed without a new CA signature, so no one but
  the CA can make a variant of a blocked certificate. The TBS contains the issuer, so the same
  contents from two CAs have different IDs.
- A key's fingerprint is computed like a CA's, `SHA-256(algorithm as 2 bytes little-endian ||
  key)`. It blocks every certificate for the key, including older ones that haven't expired yet
  and ones issued later. Usually the better choice when a key leaked or a device was lost.

Hash collisions can't help get around the blocklist: a certificate that isn't blocked but is as
good as a blocked one would need a new TBS with a CA signature. A collision could at most make an
entry block a second certificate, if a CA signed two colliding TBSes. So these hashes are
identifiers, and fixed to SHA-256 rather than bound to an algorithm (see Algorithms). A key entry
blocks one encoding of the key; a CA must not certify a blocked key again, in any encoding.

Peers check the blocklist wherever they check certificates, and reject a blocked certificate in a
handshake like any other invalid one (`REJECT` reason 3, without saying why). When the blocklist
changes, tunnels to peers whose certificates are now blocked are closed right away (see
Lifecycle), and so are handshakes in progress: the responder checks the initiator's certificate
again before it installs the tunnel on message 3, because the configuration may have changed
since message 1.

An address may have several valid certificates at once: a node gets a new key and certificate
while the old one is still valid, or two trusted CAs (e.g. during a CA rotation) certify the
same address. The handshake authenticates addresses, and that stays secure as long as every
valid certificate for an address belongs to its rightful owner and that key hasn't leaked (this
is what the Tamarin model in `verification/` proves). There is nothing more to it in the
protocol, but operators have to keep it true:

- A key that leaked (or a device that was lost) stays usable until its certificate expires,
  even if the node has a new one, unless every peer blocks it. Short certificate lifetimes limit
  this, also for peers whose blocklist isn't up to date.
- A CA, or any of several trusted CAs, must never certify an address for anyone but its owner.
  Whoever holds a valid certificate for an address can act as that address, e.g. receive the
  traffic peers send to it.

### Messages

All messages are CBOR maps with the field names given here.

```
Message 1 (I → R) {
    version: 1,
    suite: uint,                // KEM suite
    aeads: [uint],              // AEADs the initiator offers
    timestamp: uint,            // Unix seconds, see Tunnel Selection
    tunnel_id: uint,            // the initiator's local tunnel ID (32 bits)
    responder: bstr,            // overlay address the initiator wants to reach (16 bytes)
    ephemeral_key: bstr,        // the suite's ephemeral public key
    certificate: bstr,          // the initiator's certificate
}

Message 2 (R → I) {
    body: bstr,                 // CBOR-encoded Body2
    signature: bstr,
}
Body2 {
    aead: uint,                 // the chosen AEAD
    tunnel_id: uint,            // the responder's local tunnel ID (32 bits)
    ciphertext: bstr,           // the suite's ciphertext
    certificate: bstr,          // the responder's certificate
}

Message 3 (I → R) {
    signature: bstr,
}
```

Each side sends data packets to the other with the tunnel ID the other one chose. The initiator
offers its AEADs in order of preference; the responder chooses the first one in that order that it
accepts as well. Since message 1 is part of the transcript both sides sign, an attacker can't
reorder or shorten the offer to force a less preferred AEAD.

With `H` the suite's hash, messages as the exact bytes that were sent, and
`H(a, b, ...) = H(len(a) || a || len(b) || b || ...)`, where `len` is the length in bytes as 8
bytes little-endian (so that the same bytes can't be split into parts in two ways):

- The responder signs `"weft handshake v1 responder" || H(msg1, body)`.
- The initiator signs `"weft handshake v1 initiator" || H(msg1, msg2)`.

### Processing

The responder, on message 1:

1. Rejects unknown versions (reason 1) and suites it doesn't accept (reason 2).
2. Rejects message 1 if `responder` isn't its own overlay address (reason 4), e.g. because the
   initiator reached it through a stale address of another node (see Endpoints), or if the
   timestamp is more than 5 minutes ahead of its own clock (reason 5, see Tunnel Selection).
3. Checks the initiator's certificate, including its own policy (reason 3). This happens before
   any expensive work.
4. Chooses the AEAD, allocates a tunnel ID, encapsulates to the ephemeral key, and signs.

The initiator, on message 2:

1. Checks the responder's certificate, and that its address is the one it wanted to reach.
2. Checks that the chosen AEAD was in its offer.
3. Verifies the responder's signature. Only then does it decapsulate, so that it never processes
   a ciphertext the responder didn't sign.
4. Derives the keys, signs message 3, and creates the tunnel.

The responder, on message 3, verifies the initiator's signature, then derives the keys and
creates the tunnel. Any failed check aborts the handshake.

### Key Schedule

With `ss_1 .. ss_n` the components' shared secrets in the suite's order:

```
prk     = HKDF-Extract(salt = "weft v1", ikm = ss_1 || ... || ss_n)
th      = H(msg1, msg2)
key_I→R = HKDF-Expand(prk, "weft v1 initiator to responder" || th, 32)
key_R→I = HKDF-Expand(prk, "weft v1 responder to initiator" || th, 32)
```

The shared secrets go into Extract, the transcript into Expand. Since the transcript contains all
public keys and ciphertexts, the keys are bound to them. The salt is reserved for an optional
pre-shared key in the future. After deriving the keys, the shared secrets and `prk` are deleted.

The transcript hash is what the initiator signs in message 3; message 3 itself isn't part of it.
It only adds the initiator's signature, which authenticates the initiator (the responder only
accepts after verifying it) but contributes nothing the keys need to be bound to. Leaving it out
also keeps the keys independent of the exact bytes of that signature, which some algorithms (ECDSA)
let an attacker change without invalidating it.

Generally, signatures may be malleable: a different encoding of a valid signature can be valid
too. So nothing in Weft may identify a certificate or message by a hash over bytes that include a
signature; certificates are identified by their public key or their TBS.

### Tunnel Selection

Direct tunnels are always preferred over relayed ones (see Relays); the rules below apply among
tunnels of the same kind.

Two peers can have several tunnels at the same time: during a rekey, or when both started a
handshake at once. All of them can receive data, but each peer sends through the tunnel with the
highest `(timestamp, th)`, where the timestamp is the one from message 1 and `th` is the
transcript hash from the key schedule, compared as an unsigned big-endian number. Both values are
covered by the handshake signatures, so both peers choose the same tunnel, and an attacker can't
influence the choice. The handshake ID is deliberately not used: it only serves the transport, and
isn't authenticated.

The initiator chooses the timestamp, so a peer can make its own tunnels win against its other
tunnels with the same node, which gains it nothing. Still, responders reject timestamps more than
5 minutes ahead of their clock (reason 5): otherwise, after a clock that ran ahead is corrected,
the tunnel with the old timestamp stays preferred until it expires. Nodes need roughly correct
clocks for certificate validity anyway. Timestamps in the past are fine.

### Lifecycle

Recommended values are given in parentheses.

- A tunnel expires a fixed time after it was established (15 minutes), and is then removed.
- The initiator of a tunnel starts a new handshake with the same peer shortly before the tunnel
  expires (1 minute), once per tunnel, but only if the tunnel was used for data in either
  direction recently (keepalives don't count). The old tunnel keeps working until it expires.
- If a peer received data through a tunnel but hasn't sent anything for a while (10 seconds),
  it sends a keepalive, which is a data packet with an empty payload.
- If a peer sent data through a tunnel but hasn't received anything through it for a while
  (15 seconds), the tunnel is considered dead and removed. Further packets use the next best
  tunnel, or start a new handshake if there is none.
- A tunnel must not be used after the peer's certificate expired, or the CA that issued it, and
  must be closed as soon as the peer's certificate isn't trusted anymore (e.g. because its CA
  was removed from the configuration, or the certificate or its key was blocked).
- A peer that removes a tunnel on purpose (shutting down, or no longer trusting the other peer)
  tells the other peer with a Close message (see Closing Tunnels).

The initiator may send data as soon as it sent message 3, so data can reach the responder before
it processed message 3. Responders should therefore briefly queue data for tunnels they are still
establishing, and deliver it once the tunnel is installed. On a rekey, the initiator should keep
sending through the old tunnel until the responder confirmed the new one, by acknowledging
message 3 or by sending data through it, since at high rates more data could overtake message 3
than such a queue holds.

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

The symmetric AEAD is negotiated per tunnel during the handshake (see Algorithms): ChaCha20-Poly1305
or AES-256-GCM. The 12-byte AEAD nonce is 4 zero bytes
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

### Roaming

A tunnel's endpoint (where its datagrams are sent) follows the peer: whenever a data packet passes
authentication and the replay check, the path it arrived on becomes the tunnel's endpoint. That
path is either a UDP address, or "sender X through relay R" (see Relays). So tunnels survive a
peer changing networks or a NAT changing its mapping, as in WireGuard.

Anyone can send packets from any address, so it matters who can move a tunnel this way:

- Only fresh packets move the endpoint. A forged packet fails authentication, and a copy of a
  packet that was already received fails the replay check. Recording a packet and sending it
  again from one's own address (or delivering it as a relay) therefore achieves nothing, unless
  that copy arrives before the original.
- An attacker whose copy arrives first is on the path (it can delay or drop the original), or at
  least sees the packets and has a faster route to the receiver. By redirecting the tunnel to
  itself, the latter becomes on-path: it can then drop or delay the tunnel's datagrams. It still
  can't read or change them. An on-path attacker could do all of this anyway.
- The redirection undoes itself: the next fresh packet from the peer's actual path moves the
  endpoint back. The attacker has to keep winning that race.

Relays add a few rules of their own on who can deliver packets and under which name, described
under Relays.

### ECN

Data packets (and all other packets) are always sent with ECN-capable transport, ECT(0), in the
outer IP header, whatever the packet inside says: copying the inner ECN field outwards, as RFC 6040
specifies for tunnels, would reveal whether the inner flow is ECN-capable. ECT(0) rather than
ECT(1), since ECT(1) identifies L4S flows (RFC 9331), which L4S-aware routers mark much earlier than
classic congestion control can handle.

When a data packet arrives marked CE (congestion experienced) in its outer header, the receiver
passes the mark on to the IP packet inside if that is ECN-capable (ECT(0) or ECT(1)), and drops it
otherwise, as RFC 6040 requires: the congested router would have dropped it, had it known. A relay
that receives a relayed datagram marked CE sends it on marked CE as well.

This costs a little efficiency for flows that aren't ECN-capable: their packets are dropped
behind the bottleneck instead of at it.

### Key Limits

Each tunnel uses a single key per direction for its whole lifetime. Rekeying always means a new
handshake, which establishes a new tunnel alongside the old one (make-before-break). Besides
time-based rekeying, each AEAD imposes limits on how much a single key may be used:

- Encryption: the sender must not exceed the AEAD's limit for the data encrypted under a key.
  For ChaCha20-Poly1305 there is no practical limit beyond the 64-bit counter. For AES-256-GCM,
  the limit is 2^36 AES blocks per key, which keeps the confidentiality bound at
  2^-57. Since the ciphertext of a data packet is at most 64 KiB, a sender can enforce this
  exactly through the counter, by deriving a packet limit from the largest packets it sends.
- Decryption: the receiver counts packets that fail authentication. Once the AEAD's limit
  is reached (2^36 for ChaCha20-Poly1305, 2^52 for AES-256-GCM), the key must not be used anymore.

Implementations should start a new handshake well before a limit is reached, and must stop
using the key once it is reached. Weft closes the tunnel at that point, so the next packet starts
a new handshake if the rekey didn't succeed in time.

So that a busy tunnel normally causes a single handshake, not one from each side, the initiator
watches both directions: its own counter, and the peer's as seen in the packets it receives. It
starts a new handshake once either reaches 3/4 of the encryption limit. For the peer's direction,
it can only estimate the limit, with its own largest packet size; a peer with a larger MTU has a
lower limit. The responder therefore starts a handshake itself only once its own counter reaches
7/8 of its limit, if the initiator hasn't rekeyed by then. Failed decryptions are only visible to
the receiver, so each side starts a new handshake itself at 3/4 of that limit.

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
| `2`         | Relayed datagram: `0x20` (forward) or `0x21` (deliver), see Relays    |
| `3`         | Reserved                                                             |

All other values are invalid, and such packets are dropped. For control messages, the low nibble
of the first byte must be zero; for relayed datagrams, it is 0 or 1. The current implementation
only carries IPv6 packets, and drops IPv4 packets.

If a TCP or UDP header directly follows the fixed IPv6 header, its checksum may be partial: the
field may hold only the pseudo-header sum (folded, not complemented), as the kernel hands packets
over with checksum offload. Senders don't need to complete it, because the AEAD already protects
the whole packet much more strongly. For TSO superpackets, this saves computing a checksum over
every segment, which the receiver would ignore anyway. Receivers must not rely on such a checksum,
and must complete it before the packet leaves the host. Weft writes every such packet to TUN with
`NEEDS_CSUM` and the pseudo-header sum, so the kernel delivers it locally without a check, and
completes the checksum if it forwards the packet. Packets with extension headers in front, and
other protocols, always carry complete checksums.

The receiver must check that the source address of an IP packet is allowed for the tunnel it
arrived on (currently only the peer's overlay address), and drop it otherwise. Without this
check, a peer could inject packets with arbitrary source addresses. Likewise, the destination
address must be the receiver's own overlay address: otherwise, a peer could reach the host's other
addresses (e.g. loopback, or other interfaces' addresses), and anything beyond it if the host
forwards packets.

## Control Messages

Control messages travel through tunnels like IP packets (see Payload): the byte `0x10`, followed
by a CBOR map with integer keys. Key 0 is the message type; unknown keys are ignored, and messages
of unknown types are dropped.

| Key | Field     | Encoding                                                                 |
|-----|-----------|--------------------------------------------------------------------------|
| 0   | `type`    | uint                                                                     |
| 1   | `overlay` | bstr, an overlay address (16 bytes)                                      |
| 2   | `addrs`   | array of bstr, underlay addresses: IPv6 address (IPv4 as IPv4-mapped) and port in big endian (18 bytes each), at most 8 |
| 3   | `relays`  | array of bstr, overlay addresses (16 bytes each), at most 8; optional, absent means empty |

| Type | Message  | Fields             | Direction           |
|------|----------|--------------------|---------------------|
| 1    | Report   | `addrs`, `relays`  | node → lighthouse   |
| 2    | Query    | `overlay`          | node → lighthouse   |
| 3    | Answer   | `overlay`, `addrs`, `relays` | lighthouse → node |
| 4    | Punch    | `overlay`, `addrs` | lighthouse → node   |
| 5    | RelayRegister | (none)        | node → relay        |
| 6    | NotARelay | (none)            | relay → node        |
| 7    | Close    | (none)             | either              |

A message is malformed (and dropped) if a field its type needs is missing or has the wrong
encoding.

### Closing Tunnels

A peer that removes a tunnel on purpose sends Close through it first: when it shuts down (through
every tunnel it has), and when it stops trusting the other peer's certificate (see Lifecycle).
The receiver removes the tunnel the Close arrived on, and only that one: a Close that is delayed
can't hit a newer tunnel, e.g. one established after a quick restart. Without a tunnel to the
sender left, a lighthouse forgets the sender's Report and a relay its registration; a restarted
node reports and registers again. A Close is sent once; if it gets lost, the receiver finds out
when the tunnel goes dead, as without it.

Without Close, a peer keeps sending through its tunnel to a node that restarted until the tunnel
goes dead (15 s): the restarted node doesn't know the tunnel, and drops its packets. Like all
control messages, Close is authenticated and replay-protected by the tunnel, so only the peer
itself can close its tunnels, which it could also do by going silent.

### Lighthouses

Lighthouses tell nodes where to reach other nodes. Every node keeps a tunnel to each lighthouse
and sends it a Report as soon as the tunnel is up, then periodically (recommended: every 30 s;
this also keeps the tunnel in use, so it is rekeyed). The Report lists the node's relays (see
Relays), and underlay addresses the node can be reached at in addition to the one the lighthouse
sees, e.g. port forwardings (often none). The lighthouse attributes the Report to the peer of the
tunnel it arrived on, so that nodes can only report for themselves, and forgets it after a while
without a new one (recommended: 90 s).

To reach a peer it has no address for, a node sends a Query to all lighthouses (recommended:
again every second, for up to 5 s). A lighthouse answers with the endpoint of its tunnel to the
peer first (the address the peer's NAT shows), then the reported addresses, then any it has
configured, and the peer's relays; empty lists mean it doesn't know the peer. The node takes the
first non-empty Answer and connects (see Relays, Connecting), and gives up once all lighthouses
answered with empty lists. Nodes only accept Answers from lighthouses, and only lighthouses
accept Reports and Queries.

A node can report any addresses, so it can make others send to addresses it chooses: nodes that
want to reach it send message 1 to all of its addresses at once and retransmit it until one
answers (see Endpoints), and nodes the lighthouse asks to punch send PUNCH packets to them (see
Hole Punching). Trying all addresses at once avoids a round trip per connection, which is why
Weft accepts this, within limits:

- Lists have at most 8 entries (addresses, and likewise relays), more than honest nodes need
  (the address the lighthouse sees, port forwardings, LAN addresses). So a node that others want
  to reach can make each of them send at most about 8 times its message 1 (a few KB, about 25 KB
  with the conservative algorithms) per retransmission to addresses of its choice, and only
  while they try to reach it.
- PUNCH packets are a single byte, nodes punch each address only a few times at once, and the
  answers go to the punching node, so they can't be used to probe networks.
- Addresses nobody can send to (unspecified, multicast, IPv4 broadcast, port 0) are dropped
  when decoding. Loopback and private addresses are kept on purpose: nodes on the same host or
  LAN reach each other through them.

### Hole Punching

A NAT usually only lets packets in from addresses the node behind it has sent packets to. So
when a lighthouse answers a Query for a node it has a tunnel to, it also sends that node a Punch:
`overlay` and `addrs` are the requester's overlay address and its addresses (as in an Answer). The
node then sends a few PUNCH packets to each address (recommended: 3, one second apart), unless it
already has a tunnel to the requester. They open its NAT for the requester's handshake, which the
requester retransmits in the meantime; the requester's own NAT is already open, since it sent
message 1 to the node first. Nodes only accept Punch messages from lighthouses, and limit how many
addresses they punch at once.

This relies on timing: each side's first packet must leave its own NAT before the other side's
first packet arrives there, since many NATs (Linux among them) otherwise remember the unanswered
inbound packet and give the outgoing one a different port. The lighthouse sends the Punch right
after the Answer, so both sides start within roughly the difference of their latencies to the
lighthouse, which is at most their latency to each other.

## Relays

Nodes that may not be reachable directly (e.g. mobile devices behind restrictive NATs) choose
relays in their configuration; nodes that relay for others are configured as relays. There are
no chains: a relay and both nodes using it must reach each other directly.

### Relayed Datagrams

A relayed datagram is a complete handshake or data packet between two nodes A and B (the inner
datagram), carried in the payload of data packets of the tunnels A–R and R–B, for a relay R:

```
A → R:  0x20 | B (16 bytes) | inner datagram      ("forward to B")
R → B:  0x21 | A (16 bytes) | inner datagram      ("from A")
```

R learns A's address from the tunnel the datagram arrived on, and never sees the contents of the
inner datagram. B handles the inner datagram as if it had arrived over UDP, with "A through R"
as its endpoint: answers go back the same way. A relayed datagram is 49 bytes larger than the
inner one (header, type, address and tag of the outer data packet).

Only relays B trusts can deliver to it at all (see Registration): its own relays, for any sender,
and relays it reaches a peer A through itself, only under the name A. The sender's name is
written by R, so it isn't authenticated by itself, but B checks it against what is:

- A data packet delivered under the name A must belong to a tunnel with peer A. Otherwise, it is
  dropped before decryption, and the tunnel doesn't roam.
- A message 1 delivered under the name A is only answered if the initiator's certificate is for
  A; otherwise, the responder rejects it (reason 3).
- An initiator connecting to B through R accepts answers through R only under the name B, since
  it chose that path itself, and it checks the responder's certificate for B as usual.

So a relay can only deliver a sender's authenticated datagrams under that sender's own name, which
is just relaying. (Without the first check, a relay that B only reaches A through could deliver
another peer's datagrams under the name A.) The relay can't read or change the datagrams, and it
can only move a tunnel to itself with fresh packets of that tunnel, i.e. by being on its path
(see Roaming).

### Registration

A node sends RelayRegister to each of its relays as soon as the tunnel is up, then periodically
(recommended: every 30 s). A relay remembers registered nodes for a while (recommended: 90 s).
A node that isn't a relay answers RelayRegister with NotARelay, so that a misconfiguration shows
up.

A relay forwards a datagram from X to Y if Y is registered with it; this opens (or refreshes) the
relay connection (X, Y). From Y back to X, it only forwards while that connection exists. So a
registered node can be reached through its relay, and answer, but can't send through it to
anyone else. Connections expire when unused for a while (recommended: 3 minutes).

A node accepts datagrams delivered by a relay R from a sender X only if R is one of its own
relays (it chose to be reachable through R), or if it reaches X through R itself, in a handshake
or tunnel. Otherwise, any node could deliver datagrams "through itself" that the node never asked
for, e.g. copies of a direct tunnel's datagrams, which roaming would then follow (see Roaming and
Relayed Datagrams).

### Connecting

A node connects to a peer with two handshakes in parallel: one to all of the peer's direct
addresses at once (see Endpoints), and one through all of its relays at once, if it has any.
Both may succeed; then the direct tunnel is used, and the relayed one stays as a fallback until
it expires unused (see Tunnel Selection, where direct tunnels rank above relayed ones).

When a relayed tunnel is rekeyed, the initiator also tries the peer's direct addresses again, so
that the connection moves to the direct path as soon as that works.

### MTU

Relayed datagrams are 49 bytes larger, so with a TUN MTU that fills the underlay's path MTU,
relayed packets would exceed it. Instead of letting them be fragmented, a node answers IPv6
packets that are too large for a relayed tunnel (each segment, for superpackets) with an ICMPv6
Packet Too Big for the TUN MTU minus 49, written back into its TUN device, as if it came from the
destination. The operating system then uses the smaller MTU towards relayed peers only; direct
peers keep the full MTU. If the TUN MTU minus 49 is below IPv6's minimum of 1280 bytes, which no
Packet Too Big can ask for, relayed datagrams are sent anyway, and fragmented by the sender's
kernel.
