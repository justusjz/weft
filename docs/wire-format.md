# Weft Wire Format and Protocol

This document specifies Weft's protocol: how all packets are encoded, and how peers behave, from
handshakes and tunnels to lighthouses and relays. Where alignment and compactness matter (data
packets and the handshake transport), packets use binary layouts; everything else is CBOR (see
Encoding).
Recommended values (timers, limits) are those of the implementation. How to configure a node is
described in [configuration.md](configuration.md).

## Encoding

Weft uses a subset of CBOR (RFC 8949): unsigned and negative integers, byte and text strings,
arrays, maps, `true`, `false` and `null`. Map keys are unsigned integers or text strings. A
decoder rejects as malformed:

- anything else: tags, floating-point numbers, other simple values;
- indefinite lengths, and integers, lengths and counts not in their shortest form;
- other map keys, and a key that occurs twice in the same map;
- arrays and maps nested more than 16 deep;
- text strings that aren't valid UTF-8;
- trailing bytes: a value must span exactly the bytes it is decoded from. The only exception is
  a control message's padding (see Padding), which the AEAD authenticates.

This is CBOR's deterministic encoding (RFC 8949, section 4.2.1), and messages (handshake messages,
including the body of message 2, and control messages) must also have their map keys sorted by
their encoded bytes; anything else is malformed. Only certificates and files may have their keys
in any order: Weft up to 0.1.6 wrote them in an order of its own, and they must stay valid.
Encoders always sort them, i.e. they always write the deterministic encoding.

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
| 12     | 16   | Token                                                       |

Receivers drop packets whose reserved byte isn't zero, so that a later version can give it a
meaning that older peers don't silently misread.

The handshake ID is chosen randomly by the initiator, and identifies the handshake on both sides.
Since it can't be guessed, it keeps off-path attackers from injecting packets into a handshake.
Everyone who sees message 1 learns it, though (see Endpoints, Injection). The handshake's security
doesn't depend on it: injected packets can only make a handshake fail.

The token is the responder's proof that the initiator receives packets at its address (see
Tokens). The initiator sends zero until it received a token, and then echoes it.

### Fragments

Each message is split into fragments, which are sent as packets of kind `FRAGMENT`:

| Offset | Size  | Field                                     |
|--------|-------|-------------------------------------------|
| 28     | 2     | Fragment index (0-based)                  |
| 30     | 2     | Fragment count                            |
| 32     | ≤1200 | Fragment payload                          |

All fragments of a message except the last one carry the same amount of payload, between 512 and
1200 bytes; the last one carries at least one byte (unless it is the only one), and no more than
the others. The fragment count must be the same in all fragments of a message. A message is
fragmented the same way on all of a handshake's paths, since the receiver combines fragments from
all of them (see Endpoints).

Senders use 1200 bytes (less where a path needs it, see Path MTU), so that every fragment fits
into 1232 bytes of UDP payload, the minimum guaranteed by IPv6, except when a handshake includes a path through a relay: relayed handshake
packets are 51 bytes larger plus padding (see Relays), which would exceed an IP packet of 1280
bytes. So an initiator that sends message 1 through a relay (among other candidates or alone) uses
1100 bytes for messages 1 and 3, which makes a relayed fragment an IPv6 packet of 1232 bytes. The
responder uses the size of message 1's fragments for message 2 (if message 1 was a single
fragment, 1100 bytes if one of its endpoints is a relay, 1200 otherwise).

Receivers learn the size from the first fragment other than the last that arrives, and drop
fragments that don't match it, as well as a first such fragment that is smaller than a last one
that arrived before; as with fragments that differ in content, the first copy counts (see
Injection). Implementations may limit the size of messages they accept (by default 128 KiB; the
largest messages today are about 50 to 60 KB, message 2 with the conservative algorithms), and drop
fragments whose count and size imply a larger message. A handshake packet is never longer than a
full fragment (1232 bytes), so receivers should drop longer datagrams of this type before spending
anything on them.

### Acknowledgements

The receiver of a message acknowledges the fragments it has received with packets of kind `ACK`:

| Offset | Size | Field                                                         |
|--------|------|---------------------------------------------------------------|
| 28     | 2    | Fragment count of the acknowledged message                    |
| 30     | n    | Bitmap of received fragments, n = ceil(count / 8) bytes       |

Bit `i % 8` of byte `i / 8` of the bitmap is set if fragment `i` was received. The bits past the
last fragment are reserved and must be zero; receivers drop acknowledgements where they aren't. The message
number in the header is the number of the acknowledged message.

A message is also acknowledged implicitly by any fragment of the reply: a fragment of message 2
acknowledges message 1, and a fragment of message 3 acknowledges message 2. Message 3 is
acknowledged explicitly; the initiator also treats the first authenticated data packet from the
responder as an acknowledgement.

### Sending and Retransmission

The sender sends all fragments of a message at once, and keeps it until it is fully acknowledged.
When it receives an acknowledgement that shows progress (fragments it didn't know to be received
yet) but still lacks some, it retransmits the missing ones right away, at most once per
retransmission timeout. If a message isn't fully acknowledged within the retransmission timeout,
all fragments that weren't acknowledged yet are retransmitted, and the timeout is doubled.

Acknowledgements without progress trigger nothing. Otherwise anyone who can put packets on a path
(an on-path attacker, or a relay) could make a side resend a whole message for every small
acknowledgement it replays, many times the bytes it sends itself, towards the peer. Since an
acknowledgement can show progress only once per fragment, and progress rounds are at most one per
timeout, a message's fragments go out on a path only a bounded number of times. As a safety net,
a sender also stops sending a message on a path once it has sent 16 times its size there (the
timer schedule above allows about 10 copies within the 30 s a handshake may take).

Before the first answer, a large message 1 goes in full only to the preferred candidates, and
retransmissions to the other candidates repeat only fragment 0 (see Endpoints). Once the
initiator locks to an endpoint, all fragments still missing go there. A `COOKIE` doesn't lock
(see Tokens); the initiator repeats there what it had sent to that candidate, with the new token:
all fragments to a preferred candidate, fragment 0 to the others. It does so at most once per
candidate, so that replayed or forged cookies can't make it resend message 1 again and again; later
cookies only update the token. Only a fragment of message 2, or an acknowledgement of the current
message 1 with its fragment count, locks the initiator to an endpoint; a stale or mismatched
acknowledgement doesn't. Acknowledgements are unauthenticated, and whoever is at a candidate's
address (e.g. one the peer no longer has) sees message 1 and its handshake ID: so if the handshake
had other candidates and the endpoint the initiator locked to doesn't deliver all of message 2 in
time, the initiator gives the handshake up and starts a new one with the other candidates, without
that one. In time means: a fragment of message 2 within a while (recommended: 10 s) of message 1
being fully acknowledged, and all of message 2 within twice that of the lock (an acknowledgement
of only part of message 1, or a stray fragment of message 2, locks too). Otherwise such an address
could keep winning the lock and hold every attempt until it gives up.

Message 2 may still arrive through other paths than the locked one (the responder sends it to
every endpoint message 1 came from, until it locks itself). If the locked endpoint delivered no
fragment of message 2 at all, the initiator locks to the endpoint that delivered its last
fragment instead, and sends message 3 there and installs the tunnel there: otherwise a forged
acknowledgement from a candidate's address would send message 3 to that address, where the
responder never gets it, and leave the tunnel on it. (If the locked endpoint delivered part of
message 2, it stays: the responder locks to where the initiator's acknowledgements go, and both
should agree.) An acknowledgement of message 3 only counts from the locked endpoint. (See Tokens
for how the initiator learns each endpoint's token.)

The receiver sends an acknowledgement once a message is incomplete and no new fragment of it has
arrived for a short time (recommended: 10 ms). When it receives fragments of a message it has
already completed, it acknowledges that message in full again.

Recommended timers: an initial retransmission timeout of 500 ms; after the first reply, twice
the measured round trip time (at least 50 ms); doubled on every timeout, up to 4 s, and reset
whenever an acknowledgement shows progress. A handshake is abandoned after 30 s.

### Endpoints

A peer may have several candidate endpoints, most of which may not work: its direct addresses
(from the configuration or a lighthouse), and its relays (see Relays). An initiator runs a single
handshake per peer at a time, over all of them (private addresses that a lighthouse told are
handled with more care, see Private Addresses): it sends message 1 to every candidate at once,
direct and relayed, with the same handshake ID, and from the first answer on, sends only to the
endpoint it came from (see below). So connecting to a peer costs one key generation, one
decapsulation, one signature and one verification on the initiator's side, however many paths
there are. If the first answer comes through a relay, the tunnel starts out relayed and moves to a
direct path later (see Path Migration).

A large message 1 (more than two fragments, as with the conservative suites) doesn't go to every
candidate in full: with 17 candidates and 20 KB, that would be over 300 KB at once, most of it to
addresses that never answer, and enough to congest a slow uplink, so that the copy on the path
that works is lost behind the others. Instead, the initiator sends all fragments to at most two
preferred candidates, one direct and one relayed, and only fragment 0 to the others:

- The preferred direct candidate is the tunnel's current endpoint on a rekey, if it is direct;
  otherwise the direct endpoint the last tunnel to the peer used, if it is among the candidates;
  otherwise the first direct candidate (configured addresses come before those a lighthouse
  reported).
- The preferred relayed candidate is the tunnel's current endpoint on a rekey, if it is relayed;
  otherwise the first of the peer's relays that the initiator has a tunnel to; otherwise the first
  of the peer's relays.

Fragment 0 still races the paths: an acknowledgement of it is an answer like any other, so the
initiator locks to whichever path answers first, and sends the remaining fragments there (see
Sending and Retransmission). Fragments that already reached the responder over a preferred
candidate count for that, since the responder reassembles message 1 from all paths. So a faster
path (e.g. a LAN address, while the preferred candidate is a public one) still carries the
handshake, and only if no preferred candidate works does connecting take one more round trip.
Messages of one or two fragments go to every candidate in full: limiting them would save little,
and cost that round trip.

The same message 1 can therefore reach a responder on several paths, e.g. at a LAN and a public
address, or directly and through a relay. These copies are identical (a message contains nothing
specific to a path, and every path fragments it the same way), so each side reassembles a
message in a single buffer per handshake ID, from fragments of all of the handshake's endpoints:
a fragment lost on one path can arrive on another. In particular, the responder processes
message 1 once, however many paths it arrives on, so encapsulating and signing happen once per
handshake.

Each side records the endpoints of a handshake (at most 17: 8 direct addresses and 8 relays, see
Lighthouses, plus a tunnel's current endpoint on a rekey):

- The initiator's are the candidates it sent message 1 to. It accepts fragments of message 2 from
  all of them. It sends acknowledgements and message 3 only to the endpoint of the first answer
  that isn't a `COOKIE` or `REJECT`, and drops the other candidates from then on, except as
  sources of fragments of message 2.
- The responder's are the endpoints that delivered fragments of message 1, each with its own token
  and amplification limit (see Tokens). It sends message 2 to every one of them that passes the
  cheap checks for that endpoint (for relayed datagrams, that the certificate is for the sender
  the relay names, see Relayed Handshakes), including endpoints whose first fragment arrives after
  message 2 was made. It accepts fragments of message 3 from all of them. The first packet with a
  correct token after message 2 (an acknowledgement or a fragment of message 3) locks it to that
  endpoint: from then on it sends only there.

Each side's tunnel starts with the endpoint it locked to; if the two picked different paths,
roaming lets them agree with the first data packets (see Roaming).

Both sides send packets to a peer from the local address that the peer's packets arrive at, not
from whatever address the routing table would choose. Otherwise, a host with several addresses
answers from an address the peer (or a NAT or firewall in front of it) doesn't expect.

Message 1 names the overlay address the initiator wants to reach, so another node behind a stale
address rejects it right away (reason 4). A rejection that arrives before any other packet of the
handshake just removes that candidate; the handshake continues with the others. If the chosen
endpoint turns out to be wrong later (a rejection after all, or a message 2 that fails
verification), the initiator starts a new handshake with the remaining candidates. Neither changes
any parameters of the handshake, so it is no downgrade.

### Private Addresses

Nodes report their addresses in local networks to the lighthouses, so that peers in the same
network connect there directly. But the same private address means another host in every network:
a peer's `192.168.1.5` is likely a stranger's here, who is closer than the peer and answers first.
So the initiator treats direct candidates with a private address differently, unless they come from
its own configuration. Private are 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 100.64.0.0/10,
fc00::/7, and link-local and loopback addresses.

**Who gets a handshake.** Message 1 has the initiator's certificate, which is nothing for
strangers. So it only goes to a peer's private addresses if the two nodes are likely in the same
place: if they share a public IPv4 address (that of their NAT) or a public IPv6 /64, or if the
lighthouse sees both of them at private addresses, i.e. is in their network itself. The initiator
knows its own public address from the lighthouse's ReportAck, and the peer's from the Answer. The
check can be wrong both ways (many customers share a provider's NAT, and a site may have several
public addresses): when it says yes, a stranger learns at most a certificate, and when it says no,
the tunnel starts on another path and moves to the local one with Probes (see Path Migration),
which strangers can neither read nor answer.

**One transport each.** Every such address gets a handshake of its own at the transport level: its
own handshake ID, reassembly and tokens. All other candidates share one, as described above. The
message 1 in all of them is the same, with the same ephemeral key and tunnel ID, so it still costs
the initiator one key generation. Whoever is at a private address can then only spoil its own
transport: it doesn't learn the others' handshake IDs, and its answer doesn't keep the initiator
from finishing on another one. The first message 2 that passes all checks (see Processing) wins,
and the initiator drops the other transports; a message 2 that fails them, or a rejection, only
ends the transport it came in. The initiator only starts over once none are left, or none has
brought a valid message 2 in time.

**At the responder,** the same message 1 may arrive in several handshakes. It recognizes the
copies (e.g. by a hash) and answers all of them with the same message 2, made once, while the
first is incomplete. The first valid message 3 completes the handshake, whichever transport it
arrives in, and ends the others. A responder that treats them as separate handshakes (as Weft did
up to 0.3.2) still works: each gets its own message 2, the initiator completes one of them, and
the others time out.

**Avoiding bad ones.** A host at a private address could pass on the handshake or the Probes and
then drop the data, over and over. When tunnels to a peer die at the same private address
twice within a while (recommended: 10 minutes), a node avoids that address for this peer for some
time (recommended: a minute, doubling up to an hour, and forgotten when the node changes
networks).

A node ignores addresses from a lighthouse that are its own, that are in the overlay, or that are
private and routed into a tunnel (an external route it uses) without being in a network it is
connected to itself: a tunnel must not run through itself.

### Tokens

A token proves that the initiator receives packets at an endpoint: the responder sends it there,
and only someone who receives packets there can echo it. The responder computes it without
keeping state, e.g. as a MAC with a secret key over the endpoint and the handshake ID; how is up
to the implementation, but tokens must be bound to the endpoint and the handshake ID, must not be
predictable for anyone else, and must stop being accepted for new handshakes after a few minutes
(e.g. by rotating the key). So every endpoint of a handshake has its own token, and someone who
receives message 2 at one endpoint can't prove another endpoint's address. Once a handshake
exists, the responder keeps the tokens it handed out for it, so that rotating the key doesn't
interrupt it.

The responder puts an endpoint's token into every packet it sends there, except rejections. The
initiator keeps one token per candidate endpoint: zero at first, then the one from the latest
answer that came from there (an acknowledgement of the current message, or a fragment of message
2), until the first fragment of message 2 arrives from there; after that, that endpoint's token
doesn't change anymore, and packets from there with another token are ignored, so that a forged
packet can't interrupt the handshake later. (Endpoints that delivered no fragment of message 2
yet still learn theirs: message 3 may have to go there, see Sending and Retransmission.) A
`COOKIE` only changes a token while no fragment of message 2 has arrived. It puts the endpoint's
token into every packet it sends there.

**Amplification limit.** Until an endpoint has proven its address, the responder sends at most
three times as many bytes there as it has received from there for the handshake, including
retransmissions. The initiator proves an endpoint's address with any packet that carries the
endpoint's token. The responder ignores acknowledgements for message 2 without the correct token,
so that an attacker spoofing the initiator's address can't trigger retransmissions.

**Cookies.** A responder under load (for example, with too many incomplete handshakes) may refuse
to start new handshakes for fragments without a correct token, and reply with a packet of kind
`COOKIE` instead: only the header, with message number 1 and the endpoint's token. It keeps no
state for it. The initiator then sends message 1 again, with the token in the header of every
fragment, and the responder checks it without having stored anything. This costs one round trip,
so responders should only demand tokens under load; otherwise they start the handshake right away,
and the token in their answers serves the amplification limit. A fragment of message 1 with a
token that isn't valid (e.g. an expired one) starts nothing either way, and gets a `COOKIE` with a
new token.

### Injection

Everyone who receives message 1 learns the handshake ID: every candidate endpoint (including
hosts at stale addresses), and everyone on those paths. (Not the hosts at private addresses, which
may be anyone: they get transports of their own, see Private Addresses.) Any of them can send fragments with that ID, and since the
first copy of each fragment is the one that counts, a fragment with different contents corrupts the
message: the handshake fails when its signature doesn't verify, and the initiator starts a new one
with a new ID. Reassembling per endpoint wouldn't prevent this, since such hosts can usually spoof
the initiator's address (a host in the initiator's network goes out through the same NAT
mapping), and it would cost the benefit of combining fragments from several paths.

This is the same as for other protocols whose handshakes are reassembled from several packets
before anything can be authenticated: TCP, and QUIC's Initial packets (their keys follow from a
connection ID visible on the wire), so TLS over either. An attacker who sees the traffic and can
inject packets can make handshakes fail, but it can't make a handshake succeed with the wrong
peer or keys, which the signatures prevent. Single-packet handshakes like WireGuard's avoid this,
since a packet that doesn't verify changes no state; with post-quantum keys and signatures,
messages don't fit into one packet.

### Responder Limits

Anyone can send message 1, and each one costs the responder memory for its fragments (up to the
message size limit), and once complete, an encapsulation and a signature: the certificate in
message 1 can be any public one, since the initiator only signs in message 3. So a responder
limits incomplete handshakes (recommended values in parentheses):

- In total (4096), whoever sends. New handshakes beyond that are dropped until others complete
  or give up.
- By the memory of messages that are still being received, across all handshakes (64 MiB), for
  messages 1 and 3 alike. What arrived of a message counts, not what its fragment count
  announces, so filling this takes sending that much, again whenever handshakes give up (64 MiB
  per 30 s, about 18 Mbit/s). Fragments that don't fit are dropped; a message 1 whose first
  fragment doesn't fit starts nothing. What a responder keeps until message 3 counts too: its
  copies of messages 1 and 2, and data that arrives for the tunnel before message 3. A complete
  message 1 without room for that gets no message 2, like a fragment that doesn't fit.
- Under load, i.e. while it demands tokens (from 1024), per source (16): an IPv4 address, or an
  IPv6 /64, since that is what a single host typically gets. The token proves the address, so
  this limits real senders. Not without load, since many honest nodes behind one NAT may
  connect at once.
- Through WebSocket connections (see WebSocket Paths), always: per connection (4), and through
  all connections together (1024), so that UDP and relayed handshakes keep the rest of the
  total. A token proves nothing about a connection, and the address behind it is unknown behind a
  reverse proxy. A handshake whose connection closes keeps its place until it gives up (message
  3 may still arrive on another path), so reconnecting doesn't speed up the rate of handshakes.

These limits apply to fragments that would start a new handshake. A fragment with the ID of a
handshake in progress joins it, from a new endpoint as well (up to the limit of 17 endpoints), and
costs no more than a note of that endpoint, since the handshake has one buffer per message.

A handshake that fails at the responder after it cost something counts as incomplete until the
time it would have given up: one whose message 1 fails once the responder has started to verify
its certificate's signature (e.g. the signature is wrong), and one whose message 3 doesn't verify.
The responder drops its state and further packets with its ID, but keeps its place in every limit
above. Otherwise the limits wouldn't bound the responder's work: whoever sent it could make it
fail, and have the next one at once. A message 1 that is refused before that (e.g. for its
version, its timestamp or its pre-shared key, or because the responder has no memory for it, see
above) leaves nothing: no more was spent on it than on receiving it.

Dropped fragments get no answer; the initiator's retransmissions get in once there is room. An
attacker with many addresses can still fill the total limits and delay other handshakes, but
memory stays bounded. Work for handshakes that don't complete is bounded by the rate at which
their places come free, which is no faster for one that fails than for one that goes quiet: with
4096 handshakes per 30 s, up to about 136 signatures (and as many encapsulations and certificates
verified) per second, from senders with that many addresses; up to 1024 per 30 s, about 34 per
second, before tokens are demanded, i.e. from senders that needn't receive at the addresses they
send from; and under load 16 per 30 s for each source. That is cheap with ML-DSA, but with SLH-DSA
signing keys (several milliseconds per signature), such an attacker can keep a responder's
handshake processing busy. Handshakes that complete give up their places at once, so these limits
don't bound what peers with certificates the responder trusts can ask of it.

### Relayed Handshakes

Tokens prove nothing for handshakes through a relay (see Relays): the relay's tunnel already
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
packet of kind `REJECT`: the header with message number 1 and a zero token, followed by a
single reason byte:

- 1: unknown handshake version
- 2: KEM suite not accepted
- 3: certificate rejected (expired, unknown CA, or not allowed by policy)
- 4: not the requested peer (`responder` in message 1 isn't one of the responder's addresses)
- 5: timestamp too far in the future (the initiator's clock is ahead of the responder's)
- 6: pre-shared key required (message 1 has no PSK ID, or one the responder doesn't accept)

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

KEM suites define the key exchange: an ordered list of component KEMs, the hash function
used for transcripts and key derivation, and the key schedule (see Key Schedule), which also
decides what the handshake's signatures cover: a hash of the messages, or the messages
themselves. The ephemeral public key is the concatenation of the
components' public keys, the ciphertext the concatenation of their ciphertexts, both in the
suite's order; all components have fixed lengths.

| ID | Components                          | Hash    | Key schedule |
|----|-------------------------------------|---------|--------------|
| 1  | ML-KEM-768, X25519                  | SHA-256 | concatenated |
| 2  | eFrodoKEM-976-SHAKE, P-384          | SHA-384 | concatenated |
| 3  | ML-KEM-1024, P-384                  | SHA-384 | concatenated |
| 4  | eFrodoKEM-976-SHAKE, HQC-192, P-384 | SHA-384 | concatenated |
| 5  | sntrup1277, HQC-192, P-384          | SHA-384 | concatenated |
| 6  | eFrodoKEM-976-SHAKE, P-384          | SHA-384 | XOR          |
| 7  | ML-KEM-1024, P-384                  | SHA-384 | XOR          |
| 8  | eFrodoKEM-976-SHAKE, HQC-192, P-384 | SHA-384 | XOR          |
| 9  | sntrup1277, HQC-192, P-384          | SHA-384 | XOR          |
| 10 | eFrodoKEM-976-SHAKE, P-384          | SHA-384 | XOR, direct  |
| 11 | ML-KEM-1024, P-384                  | SHA-384 | XOR, direct  |
| 12 | eFrodoKEM-976-SHAKE, HQC-192, P-384 | SHA-384 | XOR, direct  |
| 13 | sntrup1277, HQC-192, P-384          | SHA-384 | XOR, direct  |

Suites 6 to 9 (named like suites 2 to 5 with `-v2` appended, e.g. `mlkem1024-p384-v2`) are
suites 2 to 5 with the XOR key schedule, whose security rests on weaker assumptions (see Key
Schedule). Suites 10 to 13 (named with `-v3` instead, e.g. `mlkem1024-p384-v3`) are suites 6 to
9 with a direct transcript: both signatures and the key schedule's HMACs cover the messages
themselves rather than their hash, so that the handshake relies on no property of the hash
function but HMAC's (see Key Schedule). They will replace suites 1 to 9: first as an option,
then as the default in a breaking release, once nodes that support them are deployed (see
[breaking-changes.md](breaking-changes.md)). Suite 1 has no XOR version, since it relies on
X25519.

Suite 3 is the default (suite 1 was until version 0.2.0). Defaults (of suites and of signature
algorithms) only change in a breaking release, after users had the chance to roll out versions
that support the new ones: a node that defaults to a suite or algorithm its peers don't know
can't connect to them, which would break rolling upgrades. Suite 3 and algorithm 4 are supported
since 0.1.1. Suite 2 is the conservative choice: it relies on unstructured LWE and on
an elliptic curve larger than 256 bits, at the cost of larger messages (public key 15,729 bytes,
ciphertext 15,841 bytes) and some milliseconds of CPU time per handshake.

Suite 3 is one step up from suite 1 at little cost (public key and ciphertext 1665 bytes each).
P-384 keeps the classical half of the hybrid meaningful if 256-bit elliptic curves (X25519)
should fall to a classical attack. ML-KEM-1024 has module rank 4 instead of 3, which is
the parameter that known structural attacks are most sensitive to: the quasi-polynomial quantum
algorithm for Module-LWE over power-of-two cyclotomic rings ("Galactic quasi-polynomial quantum
algorithms for integral and module lattices", 2026) takes `2^(C (k² log n + k⁴)²)` steps for rank
`k`, so a larger rank raises the exponent far more than a larger ring would. That algorithm is
not practical for any ML-KEM parameter set, but rank is the margin to have if it improves.

Suite 4 is suite 2 with a code-based KEM added: against a quantum attacker it holds as long as
either unstructured LWE or HQC's assumption (decoding random quasi-cyclic codes) holds, two
problems without shared mathematics; P-384 is the classical hedge. That covers even a break of
all lattice problems, at about 4.5 KB more in message 1 and 9 KB more in message 2 than suite 2
(public key 20,243 bytes, ciphertext 24,819 bytes).

Suite 5 diversifies at a moderate size (public key 6678 bytes, ciphertext 10,922 bytes): it
holds as long as either HQC's assumption or the hardness of Streamlined NTRU Prime holds. NTRU
Prime's ring `Z[x]/(x^p - x - 1)`, with `p` prime, was chosen to avoid the structure of
cyclotomic rings (automorphisms, subfields), on which ML-KEM and the known structural attacks
rely: the quasi-polynomial quantum algorithm mentioned above explicitly doesn't cover it. So
suite 5 avoids cyclotomic number fields altogether. sntrup1277 is the largest parameter set,
the one libntruprime recommends.

sntrup1277 is Streamlined NTRU Prime as in the NTRU Prime round 3 submission and libntruprime
(public key 2067 bytes, ciphertext 1847 bytes, shared secret 32 bytes). Every byte string of the
right length decodes to some public key or ciphertext, so there is nothing to validate.

HQC-192 is HQC-3 as specified in version 5.1 of the HQC specification (2026-10-26), which
FIPS 207 is expected to standardize, possibly with changes; a version with a different encoding
will get a new suite ID. The public key is `seed (32 bytes) || s (4482 bytes)`, the ciphertext
`u (4482 bytes) || v (4480 bytes) || salt (16 bytes)`; `s` and `u` hold 35,851 bits each, so
the top five bits of their last byte are padding, which must be zero: receivers reject public
keys and ciphertexts with any of them set.

For the elliptic curve components (X25519, P-384), the "public key" is the initiator's ephemeral
public value, the "ciphertext" the responder's ephemeral public value, and the shared secret the
result of the Diffie-Hellman operation. An all-zero X25519 result must be rejected. P-384 points
are encoded uncompressed (97 bytes, `0x04 || x || y`), must be valid points on the curve, and
the shared secret is the 48-byte x-coordinate.

eFrodoKEM is the ephemeral variant of FrodoKEM (ISO/IEC 18033-2:2006/Amd 2:2026), without the
salt. It is only secure if a key pair is used for a single decapsulation, which Weft guarantees
for every suite (see "One decapsulation per key" in Processing).

Signature algorithms are bound to the public key they belong to; signatures themselves carry no
algorithm identifier. Composite algorithms concatenate keys and signatures in the order given, and
a signature is only valid if all components verify.

| ID | Algorithm                                    | Public key | Signature    |
|----|----------------------------------------------|------------|--------------|
| 1  | ML-DSA-44 and Ed25519                        | 1344 bytes | 2484 bytes   |
| 2  | SLH-DSA-SHA2-128f and ECDSA-P-384-SHA-384    | 129 bytes  | 17,184 bytes |
| 3  | SLH-DSA-SHA2-128s and ECDSA-P-384-SHA-384    | 129 bytes  | 7952 bytes   |
| 4  | ML-DSA-65 and ECDSA-P-384-SHA-384            | 2049 bytes | 3405 bytes   |

Algorithm 4 is the default (algorithm 1 was until version 0.2.0; for changing it, see the KEM
suites above). Algorithm 2 is the conservative choice for peers: its security rests
on hash functions alone, with ECDSA as a hedge against implementation errors. Signing takes
roughly 5 to 20 ms on a desktop CPU, depending on SHA-2 hardware support. Algorithm 3 is intended
for CAs: its signatures are smaller, but signing takes hundreds of milliseconds, which is only
acceptable for issuing certificates. Algorithm 4 is one step up from algorithm 1, for the same
reasons as suite 3, and stays fast. It uses ML-DSA-65 rather than ML-DSA-87 even next to the
category-5 ML-KEM-1024: a signature only has to resist attacks at the time of the handshake, while
a KEM protects recorded traffic for as long as it must stay confidential.

SLH-DSA is used in its pure form (FIPS 205, not HashSLH-DSA) with an empty FIPS 205 context
string; Weft's own context is part of the signed message instead, for all components alike (see
below).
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

Every signature covers this message, never the signed data alone:

```
len(context) || context || algorithm || data
```

where `context` is a context string given below (without a terminating zero byte), `len` its
length as 2 bytes little-endian, and `algorithm` the signature algorithm's ID as 2 bytes
little-endian. The context keeps a signature made for one purpose from being valid for another,
and its length prefix makes that hold for any set of context strings, not only for ones that
happen not to be prefixes of each other. The algorithm ID binds a composite signature to the
composite: each component signs a message that names the whole algorithm, so a component taken
out of it can't pass as a signature of a different algorithm that uses the same component key.

### Certificates

A certificate binds a public key to a node's addresses and a set of groups, and is signed by a
certificate authority (CA), or unsigned (see Pinned Certificates). It is CBOR-encoded; all binary
values are byte strings (major type 2), never arrays.

```
Certificate {
    tbs: bstr,                  // the CBOR-encoded TBS, exactly as signed
    signature: bstr,            // the CA's signature; empty if unsigned
}
TBS {
    version: 1,
    name: text,                 // human-readable
    addresses: [bstr(17)],       // the node's addresses, see below
    groups: [text],
    ? segments: [text],         // optional, see Segments
    ? hostnames: [text],        // optional, see below
    issued_at: uint,            // Unix seconds, see below
    not_after: uint,            // Unix seconds
    public_key: { algorithm: uint, key: bstr },
    issuer: bstr(32) / bstr(0), // fingerprint of the CA's key; empty if unsigned
}
```

Each entry of `addresses` is one of the node's own addresses, 16 bytes, followed by the prefix
length of its network (one byte), counted over those 16 bytes. Addresses are encoded like this
everywhere on the wire: an IPv4 address is IPv4-mapped (`::ffff:0:0/96`), and its prefix length
includes the 96 bits of the mapping, so an IPv4 /24 is /120. An IPv4-mapped address with a prefix
length below 96 is invalid, as is a certificate with no entries, more than 8, or the same address
twice. Since IPv4-mapped addresses always mean IPv4, the IPv6 addresses in `::ffff:0:0/96` can't
be used (they must not appear on the wire anyway, RFC 4291). The node is identified by the first
entry, IPv4 or IPv6; wherever this document speaks of a node's overlay address, it means that
one.

`segments` lists the broadcast domains the node is in (see Segments): at most 4 names, each
1 to 64 bytes of UTF-8 and none twice; otherwise the certificate is malformed. It's left out
when empty, so absent means none. It doesn't restrict anything (it only lets the node take part
in its segments' multicast), so older peers may ignore it like any unknown field.

`hostnames` lists the names the CA lets the node have in the network's DNS, without the zone: at
most 8, none twice, each a single label of 1 to 63 lowercase ASCII letters, digits and hyphens, not
starting or ending with a hyphen (internationalized names as A-labels); otherwise the certificate
is malformed. It's left out when empty, so absent means none. Several nodes can have the same
hostname, for a service that runs on all of them; whether that's intended is for the CA to know, and
nodes don't check it. Like `segments`, it doesn't restrict anything, so older peers may ignore it.
`name` is no substitute: it's any text, only for people to read, so a node never gets a name in DNS
from it.

A `not_after` of 2^64 − 1 is a time that never comes, so the certificate never expires; nothing
else treats it specially. Weft only creates such certificates unsigned (see Pinned Certificates):
a CA-signed certificate should expire, since that limits how long one that leaked stays usable on
peers whose blocklist isn't up to date.

A certificate (the encoded `Certificate`, signature included) is at most 32 KiB (32768 bytes)
long; a longer one is malformed. Receivers check the length before decoding anything else, so a
peer's certificate costs little work before its signature has been checked (in message 1, that's
before the responder knows anything about the initiator). The largest honest certificates are
about 20 KB: an SLH-DSA-128f signature by the CA (17,184 bytes) and an ML-DSA-65 + P-384 key
(2,049 bytes), plus 8 addresses and a few groups; the rest leaves room for names and groups, which
have no limits of their own. Issuers (`weft sign`, `weft cert`, the enrollment server) refuse to
make longer ones.

`issued_at` is when the CA signed the certificate. Peers don't check it against their clock: a
"not before" check would only reject new certificates on peers whose clock is a little behind the
CA's, which happens all the time with short-lived certificates (e.g. 15 minutes). It protects
against nothing: whoever has the CA key can choose any times, and a stolen node key is limited by
`not_after`. It only orders certificates that claim the same address (see Address Collisions).

The CA signs `tbs` with the context `"weft certificate v1"` (see Algorithms). A peer only accepts a certificate with a
version it knows.

The TBS ignores fields it doesn't know, so that later versions can add optional information
(e.g. for display, or for features peers use only if they understand them) without every peer
having to understand it first. Every key must be a text string and occur only once, in the TBS
and in `public_key`, and the known fields must be exactly as specified; otherwise the
certificate is malformed. Ignoring is only right for information that an older peer can do
without: a field that restricts what the certificate allows (e.g. fewer addresses or groups than
it lists, or a shorter validity) would be ignored by older peers, which would then accept more
than the CA meant. Such fields require a new version, which older peers reject. Unknown fields
are part of the TBS, so they are signed by the CA and part of the certificate's ID: pinning a
certificate approves them too (`weft print` shows them). The outer map (`tbs` and `signature`)
and `public_key` don't take further fields.

Certificates are public. Handshake packets aren't encrypted, so everyone on the path sees both
peers' certificates (name, addresses, groups, expiry), and anyone with a valid certificate can
get a node's certificate by starting a handshake with it, since the responder sends its own
before the initiator has proven anything. Encrypting only message 2 wouldn't change that, and in a
network where every node starts handshakes (at least with its lighthouses), message 1 shows
nearly every certificate anyway. So certificates must not contain anything confidential.
Encrypting all handshake packets with a key derived from the network's pre-shared key would hide
them from everyone outside the network (and keep outsiders from injecting into handshakes or
loading responders); that remains an option for a later version.

CAs are not certificates: a CA is a trust anchor, configured locally on every peer, consisting of
a signature algorithm, a public key, and optionally a name and an expiry time for planned
rotation. Several CAs can be trusted at the same time.

There are no certificate chains (intermediate CAs), and there won't be: with post-quantum
signatures, every certificate in a chain adds kilobytes to every handshake (an SLH-DSA-128s
signature alone is 7952 bytes), and handshakes are frequent (every tunnel is rekeyed every 15
minutes). A CA that signs certificates directly is a trust anchor itself. Rotating a CA, or
replacing one whose key leaked, means configuring the new CA on every peer, then removing the
old one (see Lifecycle). A CA's fingerprint is
`SHA-256(algorithm as 2 bytes little-endian || key)`. It only serves to find the right CA; the
certificate's security rests on the signature check against that CA's key.

A certificate is valid if its version is known, the current time isn't after `not_after`,
neither the certificate nor its key is blocked (see below), and either its ID is pinned (see
Pinned Certificates), or its issuer is a configured CA (whose optional expiry hasn't passed) and
the signature verifies with that CA's key.

#### Pinned Certificates

Instead of (or besides) trusting CAs, a peer can trust individual certificates directly, by their
IDs (`SHA-256(tbs)`, see Blocklist), like WireGuard peers trust each other's keys. This is
configured locally and nothing about it goes over the wire. A pinned certificate is valid without
any signature check: the ID fixes every byte of the TBS, the handshake proves that the peer holds
the key, and whoever pins it has seen and approved its contents (addresses, groups, expiry). It
is still subject to `not_after` and the blocklist. Pinning a CA-signed certificate makes it
independent of its CA (e.g. of the CA's expiry, or of whether the CA is configured at all).

Since a signature on a pinned certificate means nothing, it can be left out, which saves its size
in every handshake (several kilobytes with post-quantum signatures): an unsigned certificate has
an empty `issuer` and an empty `signature`. Either both are empty or neither is (and then the
issuer has 32 bytes); anything else is malformed. An unsigned certificate is only valid where it
is pinned, and never checked against a CA. Since the issuer is part of the TBS, an unsigned
certificate never has the same ID as a signed one.

Pinning trusts the certificate, never just its key: a pinned key could certify itself for any
addresses and groups. So a pinned certificate can't be renewed or changed without every peer
pinning the new one.

Unlike on the blocklist, a certificate ID is what a pin's security rests on: whoever can make
another TBS with a pinned ID is trusted with that TBS's contents. A second preimage of SHA-256
takes 2^256 work (2^128 with Grover's algorithm). More relevant is a collision: the node whose
certificate is pinned writes its own TBS, so it could prepare two colliding ones, have the
harmless one pinned, and then present the other, e.g. with someone else's addresses. That takes
about 2^128 work for SHA-256 (quantum algorithms don't do meaningfully better in practice), on
par with the other algorithms (see Algorithms).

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
  unless every peer blocks it. Once the node has a new certificate, peers that have seen it stop
  trusting the old one (see Address Collisions), but the others don't. Short certificate
  lifetimes limit this, also for peers whose blocklist isn't up to date.
- A CA, or any of several trusted CAs, must never certify an address for anyone but its owner.
  Whoever holds a valid certificate for an address can act as that address, e.g. receive the
  traffic peers send to it.

#### Address Collisions

Two valid certificates can have an address in common: after a node got a new certificate (on
renewal, usually with a new key), or when a CA gave an address to a new node while the old
node's certificate is still valid. A peer then trusts the certificate issued later (by
`issued_at`), and stops trusting the older one, for all of
its addresses, until it expires, or the newer one does (pinned certificates come first, though, see below): it closes the tunnels with it (sending Close) and rejects
handshakes with it (reason 3). It only stops trusting a certificate once it established a tunnel
with a newer one: a certificate in a handshake that didn't complete changes nothing. A peer also
rejects certificates that have one of its own addresses. A certificate that isn't trusted anymore
after a reload (blocked, or its CA removed), or that expired, doesn't take addresses either: the older ones count again.

Each peer only knows the certificates it has seen since it started; nothing about them goes over
the wire. So a node that never talks to the new certificate keeps using the old one until it
expires, and a restarted node trusts an old certificate again until it sees the newer one.
Short-lived certificates keep both windows short.

So the order is up to the CA's clock: a certificate with an `issued_at` in the future would win
every collision until it expires, and with several trusted CAs, a newer certificate of either takes
an address from the other's nodes.

Pinned certificates win every collision with ones that aren't pinned, whatever their `issued_at`:
a pin is an explicit local decision, and an unsigned certificate's `issued_at` is whatever its
holder chose. So certificates are ranked by (pinned, `issued_at`), and the higher rank wins;
among pinned certificates, as among the others, the one issued later. Whether a certificate is
pinned is decided by the current configuration, so pins added or removed later take effect on the
certificates seen before: e.g. pinning a certificate that a newer one superseded makes it win
again. Like everything else here, this only covers certificates the peer has seen: a certificate
that isn't pinned can take a pinned peer's address until the pinned peer sets up a tunnel. Certificates issued in the same second don't supersede each
other: both stay trusted. Picking one of them (e.g. by ID) would be arbitrary, and would lock out
a node whose renewal happened to lose until its old certificate expires.

### Messages

All messages are CBOR maps with the field names given here (text keys).

```
Message 1 (I → R) {
    version: 1,
    suite: uint,                // KEM suite
    aeads: [uint],              // AEADs the initiator offers
    timestamp: uint,            // Unix seconds, see Tunnel Selection
    tunnel_id: uint,            // the initiator's local tunnel ID (32 bits)
    responder: bstr,            // an address of the node the initiator wants to reach (16 bytes)
    psk_id: bstr,               // ID of the initiator's pre-shared key (8 bytes), or empty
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
    psk: bool,                  // whether the responder used the initiator's pre-shared key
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

- The responder signs `H(msg1, body)` with the context `"weft handshake v1 responder"`.
- The initiator signs `H(msg1, msg2)` with the context `"weft handshake v1 initiator"`.

Suites 10 to 13 (direct transcript) sign the input of that hash itself instead, with
`(a, b, ...) = len(a) || a || len(b) || b || ...`, so that `H(a, b) = H((a, b))`:

- The responder signs `(msg1, body)` with the context `"weft handshake v3 responder"`.
- The initiator signs `(msg1, msg2)` with the context `"weft handshake v3 initiator"`.

(All as described in Algorithms, i.e. with the context's length and the algorithm ID.) The
contexts differ between the two kinds of suites, so that no signature counts for both. Which kind
applies is decided by the suite in message 1, which both signatures cover. With a direct
transcript, the signatures rely only on the signature algorithm being EUF-CMA for messages of
any length, not on the collision resistance of `H`; every algorithm hashes the message itself
(ML-DSA and SLH-DSA internally, ECDSA with SHA-384, Ed25519 with SHA-512).

#### Extensions

Message 1 and `Body2` ignore fields they don't know, so that later versions can add optional
fields without a new handshake version, which would need every node to accept it before any node
may send it (see Rejections). This is safe because both signatures cover the exact bytes of both:
nobody else can add or strip a field on the way, the transcripts just wouldn't match. Every key
must still be a text string (and, as everywhere, occur only once); otherwise the message is
malformed.

A feature that needs both sides is requested in message 1 and confirmed in `Body2`, and only
used once confirmed, like the pre-shared key (see Pre-Shared Keys): an older responder ignores the
request and confirms nothing. Fields in `Body2` that don't answer a request can only be
informational: message 3 shows that the initiator received them, not that it understood them. The outer map of message 2 and
message 3 don't ignore unknown fields: the responder's signature doesn't cover the former, and no
signature covers the latter. For the same reason, they depend on CBOR's deterministic encoding
(RFC 8949, section 4.2.1: the shortest form of every integer and length, definite lengths, and
map keys sorted by their encoded bytes, i.e. `body` before `signature`), which every message must
use, and the receiver rejects any other encoding as malformed. Otherwise an attacker could re-encode message 2 on the way: the
responder's signature still verifies, but the initiator's transcript wouldn't match the
responder's. Certificates follow the same rule as message 1, with one difference: restrictions need a new
certificate version (see Certificates).

### Processing

The responder, on message 1:

1. Rejects unknown versions (reason 1) and suites it doesn't accept (reason 2).
2. Rejects message 1 if `responder` isn't one of its own addresses (reason 4), e.g. because the
   initiator reached it through a stale address of another node (see Endpoints), or if the
   timestamp is more than 5 minutes ahead of its own clock (reason 5, see Tunnel Selection).
3. Looks up `psk_id` among its accepted pre-shared keys. If it requires a pre-shared key and
   finds none, it rejects message 1 (reason 6); otherwise it continues without one.
4. Checks the initiator's certificate, including its own policy (reason 3). This happens before
   any expensive work.
5. Chooses the AEAD, allocates a tunnel ID, encapsulates to the ephemeral key, and signs.

The initiator, on message 2:

1. Checks the responder's certificate, and that it has the address the initiator wanted to reach
   (`responder` in message 1), as one of its own.
2. Checks that the chosen AEAD was in its offer, that `psk` is false if it sent no PSK ID, and
   that `psk` is true if it requires a pre-shared key.
3. Verifies the responder's signature. Only then does it decapsulate, so that it never processes
   a ciphertext the responder didn't sign.
4. Derives the keys, signs message 3, and creates the tunnel.

The responder, on message 3, verifies the initiator's signature, then derives the keys and
creates the tunnel. A failed check ends the transport-level handshake the message arrived in. If
the same message 1 went out in others (see Private Addresses), those go on: checking a message
changes nothing about them.

**One decapsulation per key.** The initiator generates a new ephemeral key pair for every
handshake, never uses it for another one, and deletes it when the handshake ends. It decapsulates
for at most one message 2 per handshake: the first one that passes steps 1 to 3, which don't touch
the ephemeral secret. Whether the decapsulation then succeeds or not, the secret is gone, and a
later message 2 for the same message 1, even a valid one, is ignored; a retry is a new handshake
with a new key pair. A message 2 that fails steps 1 to 3 is as if it had never arrived. So each
ephemeral key is decapsulated at most once, and only for a ciphertext the responder signed
(step 3).

This is why the XOR key schedule only needs the KEMs to be IND-CPA secure, not IND-CCA. The only
decapsulation an attacker can obtain under an honest initiator's key is of a ciphertext signed
with a responder key it controls: its own, or one it compromised. That handshake's keys aren't
secret from the attacker anyway, and the key pair is never used again, so the decapsulation
tells it nothing about any other handshake (see `verification/cryptoverif`). The responder
encapsulates with fresh randomness every time; answering a repeated message 1 more than once only
means several encapsulations to the same public key, which IND-CPA covers.

### Key Schedule

With `ss_1 .. ss_n` the components' shared secrets in the suite's order, `H` the suite's hash,
and `th = H(msg1, msg2)`, suites 1 to 5 use the concatenated key schedule:

```
prk = HKDF-Extract(salt = "weft v1" [|| psk], ikm = ss_1 || ... || ss_n)
```

and suites 6 to 9 the XOR key schedule, with one HMAC per component, keyed by its shared secret,
and a one-byte tag (the component's position, from 1, or `0xFF` for the pre-shared key):

```
prk = HMAC-H(ss_1, 0x01 || th) XOR ... XOR HMAC-H(ss_n, n || th) [XOR HMAC-H(psk, 0xFF || th)]
```

Suites 1 to 9 then derive the keys from `prk` with HKDF-Expand (with `H`):

```
key_I→R = HKDF-Expand(prk, "weft v1 initiator to responder" || th, 32)
key_R→I = HKDF-Expand(prk, "weft v1 responder to initiator" || th, 32)
```

Suites 10 to 13 use the XOR key schedule with the direct transcript `t = (msg1, msg2)` (the
length-prefixed messages, as for the signatures above) in place of `th`, and their own labels,
without the transcript in Expand:

```
prk = HMAC-H(ss_1, 0x01 || t) XOR ... XOR HMAC-H(ss_n, n || t) [XOR HMAC-H(psk, 0xFF || t)]
key_I→R = HKDF-Expand(prk, "weft v3 initiator to responder", 32)
key_R→I = HKDF-Expand(prk, "weft v3 responder to initiator", 32)
```

`prk` is already bound to the whole transcript, so the labels alone keep the two keys apart.

The keys are 32 bytes long, the key size of both AEADs specified here; an AEAD with a different
key size would use its own. In the XOR key schedule, `prk` has the length of the hash (48 bytes
for SHA-384), and is used for nothing but these two expansions.

The transcript goes into every HMAC of the XOR key schedule, and in suites 1 to 9 also into
Expand. Since the transcript contains all public keys and ciphertexts, the keys are bound to
them. If `psk` in message 2 is true, the pre-shared key is appended to the salt, or its term
XORed into `prk` (see Pre-Shared Keys); otherwise that term is left out. After deriving the
keys, the shared secrets and `prk` are deleted.

The XOR key schedule keeps the keys secret if any one component, or the pre-shared key, is
secure, assuming only that HMAC is a PRF when keyed by a uniformly random key (the shared secrets
of KEMs, the pre-shared key, and `prk` for Expand), and the PRF-ODH assumption for HMAC keyed by a
Diffie-Hellman result. Each term is pseudorandom by itself if its key is, and XORing it with terms
the attacker knows keeps it so; the distinct tags keep the inputs of the terms apart even if two
components produced the same secret. CryptoVerif proves this for the whole handshake, with
forward secrecy and any number of nodes, using no random oracle (see `verification/cryptoverif`).
With a direct transcript (suites 10 to 13), that is all: the proofs there have no hash function
in them. With `th` (suites 6 to 9), they also assume that `H` is collision resistant, both for
the signatures and for the HMACs' input. The concatenated key schedule needs stronger
assumptions for the same claim: with all but one component broken, the attacker knows part of
HMAC's message, so it needs HMAC to be a split-key PRF, or a random oracle.

The transcript (`th`, or `t` for suites 10 to 13) is what the initiator signs in message 3;
message 3 itself isn't part of it. It only adds the initiator's signature, which authenticates
the initiator (the responder only accepts after verifying it) but contributes nothing the keys
need to be bound to. Leaving it out also keeps the keys independent of the exact bytes of that
signature, which some algorithms (ECDSA) let an attacker change without invalidating it.

Generally, signatures may be malleable: a different encoding of a valid signature can be valid
too. So nothing in Weft may identify a certificate or message by a hash over bytes that include a
signature; certificates are identified by their public key or their TBS. The transcript is the
one exception: it covers message 2, including the responder's signature. An attacker who changes
that signature's encoding makes the initiator's transcript differ from the responder's, so
the responder rejects message 3, as if message 3 had been dropped. It can't make the two sides
complete a handshake with different keys. Both sides still agree on everything the responder
signed (the Tamarin model checks both, see `malleable_transcript` and
`agreement_initiator_transcript` in `verification/weft.spthy`).

### Pre-Shared Keys

A network may additionally use a pre-shared key (PSK): 32 random bytes known to all its nodes.
It is a hedge against broken public-key cryptography: as long as the PSK stays secret, recorded
traffic stays confidential even if all KEMs of the suite are broken (harvest now, decrypt later),
and an attacker who can forge signatures still can't man-in-the-middle a tunnel, since it can't
compute either side's keys. It doesn't protect against insiders: every node knows the PSK. PSKs
must be random, never derived from passphrases, since the PSK ID would allow testing guesses
offline.

In the concatenated key schedule (suites 1 to 5), the PSK goes into the HMAC key of HKDF-Extract
(the salt), the shared secrets into its message. The keys stay secret if either the PSK or the
KEMs hold, assuming HMAC is a dual PRF (as TLS 1.3 does for its key schedule). In the XOR key
schedule (suites 6 to 13), the PSK's term `HMAC-H(psk, 0xFF || th)` (`|| t` for suites 10 to
13) is XORed into `prk`, and the keys stay secret if the PSK holds, assuming only that HMAC is a
PRF (see Key Schedule).

The PSK ID is the first 8 bytes of SHA-256(`"weft psk id"` || psk). It only identifies the PSK,
so it is not bound to the suite's hash. An initiator that has a PSK always sends its ID;
a responder may accept several PSKs, so that a network can rotate its PSK in three steps: every
node accepts the new PSK, then every node sends it, then every node drops the old one.

Whether the PSK was used is negotiated like the AEAD: the initiator offers it in message 1, the
responder answers with `psk` in message 2. Both are covered by the transcript signatures, so while
signatures hold, an attacker can't strip the PSK. Each side has a policy:

- With `require_psk`, a side never completes a handshake without the PSK: the responder rejects
  message 1 (reason 6), the initiator aborts on a message 2 with `psk` false.
- Without it (the default), a side continues without the PSK, e.g. with a peer that has none, or
  while a network rolls out a PSK.

The initiator never retries without its PSK in reaction to a rejection (see Rejections).

**Downgrades:** if a side doesn't require the PSK and an attacker can forge signatures, the
attacker can make that side complete handshakes without the PSK. This can't be prevented: once
signatures fail, nothing but the PSK itself attests whether one should be used, and the side's
policy allows going without. Recorded traffic is protected either way, as long as both sides
used the PSK, since downgrading needs an active attacker during the handshake. Networks where every
node has the PSK can set `require_psk` to keep the hedge if signatures break, and to turn a
missing PSK into failed handshakes instead of tunnels without it. With hash-based signatures, the
hedge is worth little: what breaks them most likely breaks HMAC too, and with it the PSK's
protection.

### Tunnel Selection

Two peers can have several tunnels at the same time: during a rekey, or when both started a
handshake at once. All of them can receive data, but each peer sends through the tunnel with the
highest `(timestamp, th)`, where the timestamp is the one from message 1 and
`th = H(msg1, msg2)` is the transcript hash, with the suite's hash (for suites 10 to 13 too,
although neither their signatures nor their keys use it). Timestamps compare as numbers;
transcript hashes compare byte by byte, lexicographically (if one is a prefix of the other, which
only happens between suites with different hash lengths, the shorter one is lower).

The ranking uses nothing but these two values, because both peers must choose the same tunnel:
otherwise each would keep its own tunnel in use, and both would be rekeyed forever, doubling the
handshake load. Both values are covered by the handshake signatures, so the peers agree, and an
attacker can't influence the choice. The handshake ID is deliberately not used: it only serves the
transport, and isn't authenticated. Neither is the path a tunnel currently takes: each peer sees
only its own view of it, and the path changes while the tunnel lives (see Path Migration). Since a
tunnel moves to the best path by itself, no tunnel needs to be preferred for its path.

`th` is only a tiebreaker, of no cryptographic relevance: both peers compute it from the same
authenticated messages, which is all the order needs. It doesn't need to be collision resistant
either: two tunnels whose transcript hashes collide would only be ordered arbitrarily, but the
same way by both peers, since they have the same transcripts.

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
  (15 seconds), the tunnel is considered dead and removed, and so are the peer's other tunnels
  that haven't received anything for as long (they carry nothing we send, so they wouldn't go
  dead by themselves until each was the one we send through). Further packets use the next best
  tunnel, or start a new handshake if there is none. A direct tunnel to a peer with relays falls
  back to a relay at this point instead (see Path Migration), and is only considered dead after
  another 15 seconds without receiving anything.
- A tunnel must not be used after the peer's certificate expired, or the CA that issued it
  (unless the certificate is pinned), and must be closed as soon as the peer's certificate isn't
  trusted anymore (e.g. because its CA was removed from the configuration, its pin was removed,
  or the certificate or its key was blocked).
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
| 1      | 1    | Flags                                 |
| 2      | 2    | Reserved, must be zero                |
| 4      | 4    | Tunnel ID (receiver's local ID)       |
| 8      | 8    | Counter (u64)                         |
| 16     | n    | Payload (encrypted)                   |
| 16 + n | 16   | Authentication tag                    |

That makes 32 bytes of overhead on top of UDP, with the AEADs specified here. Key, nonce and tag
sizes belong to the AEAD; a later one may define others. The ciphertext starts at a 16-byte aligned offset.

Flags:

- Bit 0, `RELAYED`: the sender sent this packet through a relay (see Relays). It must be set
  exactly when the packet travels as a relayed datagram.
- All other bits are reserved, and must be zero.

Receivers drop data packets with reserved bits or bytes that aren't zero, and data packets whose
`RELAYED` flag doesn't match how they arrived (set on a packet that came directly over UDP, or
clear on one a relay delivered), before decrypting them. The flags are authenticated with the
rest of the header (see below), so nobody but the sender can change them, not even a relay: a
relay that sends copies of the packets it relays directly, to make a tunnel look direct, only
produces packets that are dropped. The flag reveals nothing: a relayed packet's header is only
visible to the relay, inside the encrypted tunnels to and from it, and a packet sent directly is
recognizably direct anyway.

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
authentication and the replay check and has the highest counter received so far, the path it
arrived on becomes the tunnel's endpoint, unless it is a Probe (see Path Migration). That path is a UDP address, "sender X through relay R" (see
Relays), or a WebSocket connection (see WebSocket Paths). So tunnels survive a peer changing networks or a NAT changing its mapping, as in
WireGuard, and follow a peer that moved them between a relay and a direct path.

Anyone can send packets from any address, so it matters who can move a tunnel this way:

- Only fresh packets move the endpoint. A forged packet fails authentication, and a copy of a
  packet that was already received fails the replay check. Recording a packet and sending it
  again from one's own address (or delivering it as a relay) therefore achieves nothing, unless
  that copy arrives before the original.
- Only the newest packet moves the endpoint. A packet whose original got lost stays fresh for as
  long as it is within the replay window; without this rule, a recorded copy of it would redirect
  the tunnel even after newer packets arrived, without any race to win. Packets that legitimately
  arrive out of order don't need to move the endpoint either: a newer one came first.
- Closing a WebSocket connection the tunnel was moved to removes the tunnel only if the connection
  is one the node opened, or one a handshake was completed on. Anyone can open a connection to a
  node that accepts them and deliver a packet over it; closing that connection leaves the tunnel
  in place, for the peer's next packet to move back (or for it to expire, if the peer stays
  silent).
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
that receives a relayed datagram marked CE passes the mark on inside its tunnel to the receiver,
as the payload type `0x23` (see Relayed Datagrams), not in the outer header: so the outer header
of the second hop shows only that hop's congestion, and relays work where the system doesn't let
applications send CE (Windows).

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
| `2`         | Relayed datagram: `0x20` (forward), `0x21` or `0x23` (deliver), see Relays |
| `3`         | Fragment of an IPv6 packet: `0x30` or `0x31`, see Path MTU           |

All other values are invalid, and such packets are dropped. For control messages, the low nibble
of the first byte must be zero; for relayed datagrams, it is 0, 1 or 3; for fragments, 0 or 1. An empty
payload is a keepalive (see Lifecycle).

#### Padding

A payload may be followed by zero bytes, its padding, inside the encryption. Receivers find the
end of the payload from the payload itself (the IP packet's length field, the end of the control
message's CBOR item, the relayed datagram's or fragment's length field), and drop packets whose padding contains
anything but zeros, so that a later version can give those bytes a meaning. A payload consisting
only of zeros is a keepalive, like an empty one.

Senders pad every payload with zeros to a multiple of 16 bytes, but never beyond the largest
payload a packet of the tunnel may carry on its path (the TUN MTU, or less, see Path MTU), and
never so far that a relayed datagram grows beyond the relay tunnel's: for a payload that travels
inside a relayed datagram, the limit is lower by the relaying overhead (see Relays). Probes are
padded further, to the size they try. Keepalives stay empty. The padding blurs packet sizes a little,
but mainly, it is there so that every receiver handles padding all the time: an option nobody
uses tends to stop working without anyone noticing (as TLS found, see RFC 8701), and padding
must keep working for later uses, such as padding more coarsely or probing the path MTU.

If a TCP or UDP header directly follows the fixed IPv6 header, or the IPv4 header (with any
options) of a packet that isn't a fragment, its checksum may be partial: the
field may hold only the pseudo-header sum (folded, not complemented), as the kernel hands packets
over with checksum offload. Senders don't need to complete it, because the AEAD already protects
the whole packet much more strongly. For TSO superpackets, this saves computing a checksum over
every segment, which the receiver would ignore anyway. Receivers must not rely on such a checksum,
and must complete it before the packet leaves the host. Weft writes every such packet to TUN with
`NEEDS_CSUM` and the pseudo-header sum, so the kernel delivers it locally without a check, and
completes the checksum if it forwards the packet. Packets with extension headers in front, IPv4
fragments, and other protocols always carry complete checksums. The IPv4 header checksum is always
complete.

The receiver must check that the source address of an IP packet (IPv4 or IPv6) is allowed for
the tunnel it arrived on: one of the peer's own addresses, or in a network the receiver routes
through the peer (its configuration, not the peer, decides that), and drop it otherwise.
Without this check, a peer could inject packets with arbitrary source addresses. Likewise, the
destination address must be one of the receiver's own addresses, or in a network it serves:
otherwise, a peer could reach the host's other addresses (e.g. loopback, or other interfaces'
addresses), and anything beyond it if the host forwards packets. An IPv4 packet's total length must cover its header, and the packet
must fit into the payload; the receiver doesn't check the IPv4 header checksum (the kernel does).

## Control Messages

Control messages travel through tunnels like IP packets (see Payload): the byte `0x10`, followed
by a CBOR map with integer keys. Key 0 is the message type; unknown keys are ignored, and messages
of unknown types are dropped.

| Key | Field     | Encoding                                                                 |
|-----|-----------|--------------------------------------------------------------------------|
| 0   | `type`    | uint                                                                     |
| 1   | `overlay` | bstr, an overlay address (16 bytes)                                      |
| 2   | `addrs`   | array of bstr, underlay addresses: IPv6 address (IPv4 as IPv4-mapped) and port in big endian (18 bytes each), at most 8 used |
| 3   | `relays`  | array of bstr, overlay addresses (16 bytes each), at most 8 used; optional, absent means empty |
| 4   | `node`    | bstr, an overlay address (16 bytes); optional, absent means the same as `overlay` |
| 5   | `seq`     | uint, at most 2^32 - 1                                                    |
| 6   | `size`    | uint, at most 2^16 - 1                                                    |
| 7   | `interval` | uint, seconds, at most 2^32 - 1                                         |
| 8   | `addr`    | bstr, an underlay address like an entry of `addrs` (18 bytes); optional  |
| 9   | `segment` | text, a segment's name (1 to 64 bytes, as in certificates)               |
| 10  | `members` | array of bstr, overlay addresses (16 bytes each), at most 32 used        |
| 11  | `connect` | `true`; optional, absent means no (see Reverse Connects)                 |

| Type | Message  | Fields             | Direction           |
|------|----------|--------------------|---------------------|
| 1    | Report   | `addrs`, `relays`, `interval` | node → lighthouse |
| 2    | Query    | `overlay`, `connect` | node → lighthouse |
| 3    | Answer   | `overlay`, `node`, `addrs`, `relays` | lighthouse → node |
| 4    | Punch    | `overlay`, `addrs`, `relays`, `connect` | lighthouse → node |
| 5    | RelayRegister | (none)        | node → relay        |
| 6    | NotARelay | (none)            | relay → node        |
| 7    | Close    | (none)             | either              |
| 8    | Probe    | `seq` (optional)   | either              |
| 9    | ProbeAck | `seq`              | either              |
| 10   | RelayTooBig | `overlay`, `size` | relay → node      |
| 11   | ReportAck | `addr`            | lighthouse → node   |
| 12   | SegmentQuery | `segment`      | node → lighthouse   |
| 13   | SegmentAnswer | `segment`, `members` | lighthouse → node |

A Probe asks the other peer to answer right away: it sends an answer back through the same
tunnel, along the path the Probe arrived on (to its source address, or through the relay that
delivered it), from the local address it arrived at, without making that path the tunnel's
endpoint. The answer is a keepalive if the Probe has no `seq`, and a ProbeAck with the same `seq`
otherwise. Either way it is small, however large the Probe was (Probes may be padded, see Path
MTU), so Probes can't be used to make a node send more than it receives. Receiving a Probe never
moves the endpoint either (see Roaming); the answer moves the prober's endpoint like any other
packet. Neither Probes nor ProbeAcks count as data (see Lifecycle). See Path Migration and Path
MTU for how Probes are used.

RelayTooBig tells a node that the relay's tunnel to the node `overlay` takes less than before, or
less than a datagram the node sent through it; `size` is the largest inner datagram the relay can
deliver to it (see Path MTU).

ReportAck is a lighthouse's answer to a Report it kept (see Lighthouses).

Control messages may be lost like any datagram, so every exchange that needs an answer repeats
(Reports, Queries, Probe rounds); none relies on a single message. Receivers use that to stay
fair: a peer is authenticated, but could still send control messages (or Probes) at line rate,
more than a node handles, and crowd out everyone else's. So a receiver should limit what each
tunnel may cause; Weft allows 64 control messages and Probes at once per tunnel, and 250 more per
second, which honest peers stay far below, and drops the rest before handling them. What anyone
can send (handshake packets, ICMP errors) waits in queues of its own, so a flood of it delays
only more of the same.

A message is malformed (and dropped) if a field its type needs is missing or has the wrong
encoding. Senders put at most 8 entries into a list (32 into `members`); receivers use the first
8 (32), and ignore any further entries without looking at them, so that a later version can raise
the limit.

SegmentQuery and SegmentAnswer are described in Segments. Nodes from before them drop them as
messages of unknown type.

### Closing Tunnels

A peer that removes a tunnel on purpose sends Close through it first: when it shuts down (through
every tunnel it has), when it stops trusting the other peer's certificate (see Lifecycle), when
that certificate expires (by its clock: the other peer's may be behind), and when the tunnel
expires. A node that shuts down sends Close through its relayed tunnels first: a relay
that got one forwards nothing for the node any more. Each peer expires tunnels by its own `tunnel_lifetime`; without the
Close, a peer with a longer lifetime would keep every tunnel the other replaced by a rekey until
its own lifetime ends.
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

Lighthouses tell nodes where to reach other nodes. A node that wants to be found keeps a tunnel
to each lighthouse and sends it a Report as soon as the tunnel is up, then periodically
(recommended: every 10 s; this also keeps the tunnel in use, so it is rekeyed, and the node's NAT
open towards the lighthouse). The Report lists the node's relays (see Relays), underlay addresses
the node can be reached at in addition to the one the lighthouse sees (port forwardings, and its
addresses in local networks), and the seconds until the node's next Report (`interval`). The lighthouse
attributes the Report to the peer of the tunnel it arrived on, so that nodes can only report for
themselves, and forgets it after three intervals without a new one; it takes the interval as at
least 1 s and at most 600 s. A node that only reaches out to others (e.g. a phone) needn't report at all: it can
still send Queries, but isn't found by others.

The lighthouse answers every Report with a ReportAck through the same tunnel, with the address the
Report came from as it sees it in `addr` (the tunnel's endpoint: the address the node's NAT shows),
or without `addr` if the tunnel is relayed or uses a WebSocket path (see WebSocket Paths). Nodes use it to show the lighthouse's reachability
and their own public address (`weft status`), and to tell whether a peer is likely in the same
place (see Private Addresses). There's one ReportAck (at most 24 bytes before
padding) per Report, only through the tunnel the Report came on. Nodes only accept ReportAcks from their
lighthouses.

To reach a peer it has no address for, a node sends a Query to all lighthouses (recommended:
again every second, for up to 5 s). The Query may name any of the peer's addresses (see
Certificates), e.g. an IPv4 address a local program sends to: the lighthouse knows them from the
certificates of its tunnels. It answers with the address as queried (`overlay`), the peer's
overlay address (`node`), the endpoint of its tunnel to the peer first (the address the peer's NAT
shows; not if the tunnel uses a WebSocket path, which nobody else can send to), then the reported
addresses, then any it has configured, and the peer's relays, by their
overlay addresses; empty lists mean it doesn't know the peer. The node then handles the peer by
its overlay address: it starts the handshake for that address, and finds the peer by the other
one from then on.

A lighthouse that names the wrong node in `node` can't redirect traffic: a node only sends a
packet through a tunnel whose peer's certificate has the packet's destination address (the CA
binds addresses to keys), and only accepts packets from addresses the peer's certificate has. A
wrong answer just means a tunnel to the wrong node that carries nothing for the queried address,
like a wrong underlay address in an Answer. The node takes the lighthouse's word for which node
has the address only for connecting, and only until it knows that node's certificate or fails to
connect to it. It ignores an Answer that names a node it has a tunnel to whose certificate lacks
the address, and forgets what an Answer said once a handshake shows the node's certificate lacks
it, and when the node turns out to be unreachable (no answer to the handshake, or unknown to the
lighthouses): else a lighthouse that names a node nobody can reach would keep the node from asking
for the address again, for good. The roles the configuration gives peers by such an address
(lighthouses and relays) never follow a lighthouse's word at all, only certificates: a node is
our relay once its certificate has the configured address, and until then the address stands for
itself (in Reports, and in what the node accepts through relays); else a lighthouse could make
any node stand in for a relay, or keep the real one from being it. The node takes the
first non-empty Answer and connects (see Relays, Connecting), and gives up once all lighthouses
answered with empty lists. Nodes only accept Answers from lighthouses, and only lighthouses
accept Reports and Queries.

A node can report any addresses, so it can make others send to addresses it chooses: nodes that
want to reach it send message 1 to all of its addresses at once and retransmit it until one
answers (see Endpoints), and nodes the lighthouse asks to punch send PUNCH packets to them (see
Hole Punching). Trying all addresses at once avoids a round trip per connection, which is why
Weft accepts this, within limits:

- Only 8 entries of a list are used (addresses, and likewise relays), more than honest nodes need
  (the address the lighthouse sees, port forwardings, LAN addresses). So a node that others want
  to reach can make each of them send at most about 8 times its message 1 (a few KB, about 25 to
  40 KB with the conservative algorithms) per retransmission to addresses of its choice, and only
  while they try to reach it.
- PUNCH packets are a single byte, nodes punch each address only a few times at once, and the
  answers go to the punching node, so they can't be used to probe networks.
- Addresses nobody can send to (unspecified, multicast, IPv4 broadcast, port 0) are dropped
  when decoding. Loopback and private addresses are kept on purpose: nodes on the same host or
  LAN reach each other through them (see Private Addresses).

### Hole Punching

A NAT usually only lets packets in from addresses the node behind it has sent packets to. So
when a lighthouse answers a Query for a node it has a tunnel to, it also sends that node a Punch:
`overlay` and `addrs` are the requester's overlay address and its addresses (as in an Answer). The
node then sends a few PUNCH packets to each address (recommended: 3, one second apart). They open
its NAT for the requester's handshake, which the requester retransmits in the meantime; the
requester's own NAT is already open, since it sent message 1 to the node first.

If the node already has a tunnel to the requester, it doesn't send PUNCH packets. If that tunnel is
relayed, or direct but not local, the requester is looking for a better path (see Path Migration),
and the node sends Probes to the addresses (the private ones, if the tunnel is direct) instead: they open its NAT just the same, and since they are authenticated, they
can also move the tunnel to the direct path. PUNCH packets are only for when there is no tunnel
yet, and thus no keys to authenticate anything with. Nodes only accept Punch messages from lighthouses, and limit how many
addresses they punch at once.

A Punch makes its target send to addresses the requester reported, which needn't be its own: so a
lighthouse limits the Punches each requester may cause, whoever they go to, and those each target
gets, whoever they are for (recommended: a token bucket of 64, refilled by 4 a second, each). A
Query beyond the limit is answered without a Punch: connecting may then take longer, or fail
behind a NAT, but one node can't make the whole network send wherever it likes.

This relies on timing: each side's first packet must leave its own NAT before the other side's
first packet arrives there, since many NATs (Linux among them) otherwise remember the unanswered
inbound packet and give the outgoing one a different port. The lighthouse sends the Punch right
after the Answer, so both sides start within roughly the difference of their latencies to the
lighthouse, which is at most their latency to each other.

### Reverse Connects

A node that can't send UDP at all (behind a firewall that only lets it reach its lighthouses and
relays through WebSocket paths, see WebSocket Paths) can still be reached through its relays, but
can't reach anyone else: it has no direct path, and its relays only forward to nodes registered
with them (see Registration). So it asks the peer to connect instead. A node does this while all
of its tunnels to lighthouses use WebSocket paths: it sends its Queries with `connect`, and
doesn't start a handshake to the peer itself. If the Answer is empty, or no tunnel comes up within
a while (recommended: 10 s), it gives up, as when connecting.

The lighthouse passes `connect` on in the Punch, together with the relays of the requester's last
Report (`relays`, omitted if there are none), and without addresses (`addrs` is empty). A node
that gets a Punch with `connect`, and has neither a tunnel nor a handshake to the requester,
starts a handshake to it as if it had queried the requester and got the Punch's `relays` as the
Answer (see Connecting). It ignores `addrs` (lighthouses up to 0.2.2 still send them) and sends no
PUNCH packets: a requester that can't send UDP can't receive it either, so its addresses are of
no use, and each Punch would otherwise make the node send a whole handshake to addresses the
requester chose, as an initiator, which nothing limits the way a responder is limited. (This
gives up the case where the requester can't reach the Internet over UDP but could reach the peer
on a LAN.) It does so at most once per requester in a while (recommended: 10 s), and for at most a
few requesters at once (recommended: 16); further Punches with `connect` are ignored.

The relays forward the peer's handshake because the requester is registered with them, and the
requester accepts it through its own relays, so neither rule changes (see Relays). The peer
reaches a relay as it reaches any relay, directly, which includes a WebSocket path if the peer
has the relay's URL and can't send UDP either: so even two such nodes need only one relay
between them. A requester can only make a peer connect to the requester itself (the lighthouse
attributes the Query to the tunnel it arrived on), and only as often as the lighthouse's limit on
Punches allows (see Hole Punching). But the relays are whatever the requester's Report named, and
neither the lighthouse nor the peer checks that those nodes are relays, or the requester's: a
peer without a tunnel to one of them asks its lighthouses for it and starts a handshake to it, as
for any relay (see Connecting). So a requester can make a peer connect to up to 8 nodes of the
network of the requester's choosing per Punch, and not to anything else: they are found through
the lighthouses, the handshakes authenticate them, the firewalls of both ends apply as ever, and
a node that isn't a relay, or that the requester isn't registered with, forwards nothing (see
Registration). Lighthouses that don't know `connect` drop the
field (unknown keys are ignored), and so do nodes: the peer then only punches, and the requester
can't reach it, as before.

## Segments

The overlay has no multicast or broadcast of its own: a node drops packets from its TUN device to
multicast addresses, to 255.255.255.255 and to the broadcast addresses of its own IPv4 networks.
Segments make up for that where applications need it, e.g. for discovery (LocalSend announces
itself to 224.0.0.167:53317). A segment is a broadcast domain: the nodes whose certificates list
it in `segments` (see Certificates), at most 32 at a time. Each node configures, per segment, the
UDP destinations that belong to it: multicast or broadcast addresses, each with a port or for
any port. Several segments serve different purposes (e.g. LocalSend among friends, mDNS for a
printer), so nothing is forwarded to a segment unless the configuration says so.

Sending: a UDP packet from TUN to such a destination goes to each other member of the segments
that forward it, as it is, through the tunnel to that member. A member without a tunnel gets the
packet once the tunnel is up (like any packet that waits for one), and no one else gets it twice.
Only UDP directly after the IP header, unfragmented and not as a superpacket, is forwarded; so
are no other protocols (e.g. IGMP or MLD), which only make sense on a real link. A packet goes to
a member only if the member's certificate (which the tunnel carries) lists the segment: a
lighthouse only suggests members. The outbound firewall rules apply as to any packet from the
node's address (the packet's source), with the destination's port as the peer's port.

Receiving: a packet from a peer to a multicast or broadcast address is accepted only if a segment
that both the peer's certificate and our own list forwards that destination in our own
configuration; so a member of two segments doesn't let the members of one send to what only the
other forwards. The inbound firewall rules then apply as if the packet were for our own address
(the first one of its IP version), so that a rule for the port allows it. Neither direction is
tracked by conntrack (the answers to a multicast packet come from the members' own addresses, so
no connection would match them), and a packet the rules don't allow is dropped, never answered
with a rejection: it went to everyone.

Members: a node asks each lighthouse for each of its segments with a SegmentQuery, along with
every Report (see Lighthouses); a node that doesn't report can't take part in segments. The
lighthouse answers with a SegmentAnswer only if the asking node's certificate lists the segment.
The segment's nodes are the asking node and the nodes that report to the lighthouse whose
certificates list it. If they are more than 32, those with the newest certificates (`issued_at`,
then the lower overlay address) are in it: every lighthouse that sees the same nodes picks the
same ones, and renewing the certificates of the nodes that should be in a segment puts them in.
`members` lists them, without the asking node; it's empty if the asking node isn't one of them.
More than 32 nodes in a segment at a time is a misconfiguration, which the lighthouse logs (once
in a while), and the limit is only a backstop against it: it bounds what a node sends per
multicast packet to 31 copies per segment.

The node merges the answers of all its lighthouses: a node that one lighthouse lists is a member
until no lighthouse listed it for three Report intervals. It keeps at most 31 members per
segment. When they are that many, another one that a lighthouse lists takes the place of a member
the node has a tunnel to whose certificate doesn't list the segment, or else of a member of the
lighthouse with the most members in the segment, if those are at least two more than the listing
lighthouse's own. For this, a member the node has a tunnel to whose certificate lists the segment
counts for no lighthouse, and is never replaced; one that several lighthouses list counts for the
one of them with the fewest. So the room in a segment that certificates don't settle is shared
evenly among the lighthouses: one that lists nodes nobody else knows can't keep out the members
the others list, and loses the places it took as the tunnels to the real members come up. A
lighthouse that lists wrong members can make the node build tunnels to them (as a wrong Answer
can), but can't make it send them anything unless their certificates list the segment.

## Relays

Nodes that may not be reachable directly (e.g. mobile devices behind restrictive NATs) choose
relays in their configuration; nodes that relay for others are configured as relays. There are
no chains: a relay and both nodes using it must reach each other directly.

### Relayed Datagrams

A relayed datagram is a complete handshake or data packet between two nodes A and B (the inner
datagram), carried in the payload of data packets of the tunnels A–R and R–B, for a relay R:

```
A → R:  0x20 | B (16 bytes) | length (2 bytes) | inner datagram      ("forward to B")
R → B:  0x21 | A (16 bytes) | length (2 bytes) | inner datagram      ("from A")
R → B:  0x23 | A (16 bytes) | length (2 bytes) | inner datagram      ("from A, marked CE")
```

The length is that of the inner datagram, little-endian; the outer payload is padded like any
other (see Padding).

R delivers with `0x23` if the datagram from A arrived marked CE in its outer header (see ECN), and
with `0x21` otherwise. B treats `0x23` like a CE mark in the outer header of the datagram from R:
it passes the mark on to the inner packet (or drops it, if that isn't ECN-capable). The low nibble
is a type, not a set of flags: `0x22` (forward, marked CE) means nothing, since A sends its
datagrams unmarked, and is invalid like `0x24` to `0x2f`.

R learns A's address from the tunnel the datagram arrived on. It can't read or change inner data
packets; inner handshake packets are public anyway. B handles the inner datagram as if it had arrived over UDP, with "A through R"
as its endpoint: answers go back the same way. A relayed datagram is 51 bytes larger than the
inner one (header, type, address, length and tag of the outer data packet), plus the outer
padding. An inner data packet carries
the `RELAYED` flag (see Data Packets), so the receiver can tell, and the relay can't hide, that it
came through a relay.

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

A node connects to a peer with a single handshake, sent to all of the peer's direct addresses
(private ones only if it is likely in the same place, see Private Addresses) and through all of
its relays at once (see Endpoints). Rekeys do the same, with the tunnel's current
endpoint, the peer's known direct addresses and its relays as candidates. Whichever path answers
first carries the new tunnel; there are never separate tunnels for separate paths.

A node without a tunnel to one of those relays connects to it, too, but only directly (over UDP,
or through a WebSocket path, see WebSocket Paths), never through the relay's own relays: nothing relayed travels through a relayed tunnel (see Relayed
Datagrams). If it asks a lighthouse for the relay, it ignores the relays the Answer names, so
nodes naming each other as relays (or a lighthouse making relays up) can't lead it from relay to
relay.

Which nodes are a peer's relays is the lighthouses' word, as its addresses are: the peer's Report
says so to the lighthouse, and nothing the peer signs or its certificate says reaches the node.
(Only a node's own relays are its configuration's.) A lighthouse can therefore leave a peer's
relays out, so that a peer without a direct path can't be reached, and name others, so that the
node connects to up to 8 nodes of the lighthouse's choosing per peer; later Answers replace the
relays a tunnel falls back to (see Path Migration), so a tunnel whose direct path broke can end
up at a node that forwards nothing, until it's given up. It can't put a node of its choosing on the
path that way: a node that the peer isn't registered with forwards nothing to it, and the peer
accepts nothing through a node that isn't its own relay (see Registration). And a relay, real or
not, sees no more than any network on the path does, and can't read or change the datagrams (see
Relayed Datagrams).

### Path Migration

A tunnel isn't tied to the path its handshake took. It moves to a direct path as soon as one
works, and back to a relay if the direct path stops working. Falling back is the rare case (a
network that worked broke), so it may take a while; moving to a direct path is the common one
(the handshake's answer came through a relay first, often because hole punching takes a moment),
so it should happen as soon as the path works.

**To a direct path.** A node probes for a direct path while the tunnel's endpoint is a relay:

1. It sends a Query for the peer to its lighthouses. The Answer refreshes the peer's direct
   addresses, and the lighthouse sends the peer a Punch with the node's addresses, as when
   connecting (see Hole Punching).
2. It sends Probes through the tunnel directly to each of the peer's direct addresses, with the
   `RELAYED` flag clear, once a second for a while (recommended: 10 seconds). The peer, on the
   Punch, does the same towards the node's addresses, since it has a relayed tunnel to the node
   (see Hole Punching). Both sides' Probes open their own NATs for the other's, like PUNCH
   packets.
3. A peer that receives a Probe answers with a keepalive along the same path, without moving its
   endpoint (see Control Messages). When the answer arrives, it moves the prober's endpoint to the
   direct path, by the usual rule (see Roaming). The prober's next packets go directly, and the
   other peer's endpoint follows with the first of them.

The first round starts as soon as a tunnel's endpoint becomes a relay: when it is established
through one, or falls back to one. While the tunnel stays relayed, further rounds follow with a
growing interval (recommended: 30 s, doubling up to 8 minutes; from 30 s again when the peer's
addresses change). Probes and their answers don't count as data (see Lifecycle), so probing
doesn't keep an unused tunnel alive or get it rekeyed.

The answer proves that the path works in both directions before either peer uses it: a Probe that
only gets through one way changes nothing. That is why a Probe isn't just a keepalive sent
directly: any other packet moves the receiver's endpoint, and could move it to a path that only
works in one direction.

**To a local path.** A direct tunnel may still go out to the internet and back, e.g. since the
handshake went to the public addresses only (see Private Addresses), or since both nodes joined
the same network later. So a node also sends Probes to the peer's private addresses when it
established a tunnel as the initiator, when it changes networks, and on a Punch for the peer, if
the tunnel's endpoint is direct but neither private nor in a network the node is connected to. It
does so like for a direct path, starting with a Query, but only for a few rounds (recommended: 2).
Rekeys don't send message 1 to other private addresses than the tunnel's current endpoint and
configured ones: Probes find them.

**Back to a relay.** When a direct tunnel would be considered dead (see Lifecycle: data sent, but
nothing received for 15 seconds), a node that knows relays of the peer and has a tunnel to one of
them moves the tunnel's endpoint to "the peer through that relay" instead, and sends there, with
the `RELAYED` flag set. The peer's endpoint follows with the first relayed packet. It has to be
one of the peer's relays, where the peer is registered: the node's own relays only forward to the
peer while the peer uses them itself (see Registration). The tunnel is only considered dead if
nothing arrives for another 15 seconds after that. Probing for a direct path starts with the
fallback.

**Security.** Moving a tunnel takes fresh authenticated packets from the peer, as for roaming in
general, and the `RELAYED` flag keeps a relay from presenting relayed packets as direct ones. The
answers to Probes go to the path a Probe came from, so whoever delivers a copy of a Probe first
gets a keepalive at most, and only if it is on the Probe's path. A host at one of the peer's
direct addresses that isn't the peer (a stale address, or a private address that means another
host in the node's network) can forward the Probe to the peer and the answer back, and so carry
the tunnel's datagrams from then on. It still can't read or change them, and the same host can
already do this with messages 1 and 2 of a handshake (see Endpoints): it becomes a relay that
nobody chose, i.e. on the path, as discussed under Roaming.

## WebSocket Paths

Some networks block UDP, or everything but HTTP(S) and often only through a proxy. A node in such
a network can reach its lighthouses and relays through WebSocket (RFC 6455) over TLS instead, on
port 443, like a web application would. This is a path like a UDP address, for tunnels to
lighthouses and relays only: other nodes neither accept nor open WebSocket connections, and
reach a node behind such a network through its relays (see Relays, Reverse Connects). It aims at
working through strict firewalls and TLS interception, not at being hard to recognize for someone
looking for it, and it is slower than UDP: TCP retransmits and orders what Weft would rather
lose, so it is only used where UDP doesn't work.

### Connections

A lighthouse or relay accepts WebSocket connections at a URL, usually behind a reverse proxy (e.g.
Caddy) that terminates TLS with a publicly trusted certificate and passes the connection on as
plain HTTP. A node connects to the URL from its configuration (`wss://` or, for tests, `ws://`),
optionally through an HTTP proxy (`CONNECT`):

- TLS 1.2 or 1.3, with the URL's host name as SNI and ALPN `http/1.1`. The node doesn't check the
  server's certificate at all: Weft's handshake authenticates the peer, and whatever terminates TLS
  (the reverse proxy, a TLS-intercepting firewall) only sees Weft's datagrams, which are
  encrypted and authenticated anyway, or public (see Certificates). So TLS interception doesn't
  break the path.
- An HTTP/1.1 `GET` of the URL's path with `Upgrade: websocket`, `Connection: Upgrade`,
  `Sec-WebSocket-Version: 13` and a random `Sec-WebSocket-Key`, and no subprotocol or extensions.
  The server answers `101 Switching Protocols` with the matching `Sec-WebSocket-Accept`, and
  anything else (another path, a request without the upgrade) with `404 Not Found`, like a web
  server that has nothing there.

Each Weft datagram (handshake, data or PUNCH packet, exactly as over UDP) is one binary WebSocket
message. Clients mask their frames and servers don't, as RFC 6455 requires; a server closes
connections with unmasked frames. Receivers reassemble fragmented messages (proxies may split
them), answer Pings with Pongs, ignore Pongs, and close the connection on text messages,
messages larger than 65,535 bytes, and anything else RFC 6455 calls a protocol error. Every
connection is its own path: a datagram's endpoint is the connection it arrived on, and answers go
back through it, so tokens, amplification limits and roaming apply as for UDP addresses, with the
connection in place of the address. A token proves nothing more than that the sender holds the
connection, which it opened itself, so a responder limits incomplete handshakes through
connections like those through relays (see Responder Limits). A connection never carries the
`RELAYED` flag: it is a direct path to the lighthouse or relay.

A node sends a WebSocket Ping if it sent nothing through a connection for a while (recommended:
20 s), since proxies close idle connections, and closes connections that carried no datagram
either way for a while (recommended: 60 s, longer than the interval of RelayRegister, which keeps
a quiet tunnel to a relay in use). A lighthouse or relay limits how many connections it
keeps (recommended: 4096), and closes those that complete no handshake within a while
(recommended: 10 s, like an HTTP request that takes too long). At the limit, a new connection
takes the place of the oldest one that completed no handshake yet, and is only closed right away
if there is none: otherwise, whoever opens connections and leaves them idle would keep everyone
else out for as long as they last.

### Using WebSocket Paths

A node only uses a WebSocket path when UDP doesn't work: if a handshake to a lighthouse or relay
gets no answer over UDP for a while (recommended: 5 s), the node connects to its URL and adds the
connection to the handshake's candidates, sending message 1 there in full. A tunnel that uses a
WebSocket path probes for UDP like a relayed tunnel does (see Path Migration: Probes to the
peer's addresses, from 30 s doubling to 8 minutes), and moves to UDP as soon as an answer arrives;
the connection then closes once unused. If a connection breaks, the tunnels using it fall back
to a new handshake, which tries UDP again first.

TCP doesn't lose datagrams, it delays them, and Weft's tunnels carry TCP connections that react to
loss, not delay: queueing datagrams behind a slow connection would make every connection inside
wait for the slowest. So a node sends datagrams through a connection with as little buffering as
possible (no Nagle, a small unsent buffer, on Linux `TCP_NOTSENT_LOWAT`), and drops them when the
connection can't take more, as a full UDP socket would.

A WebSocket path has no path MTU of its own: TCP carries datagrams of any size. Its limit is the
TUN MTU, and nodes don't probe it (see Path MTU); a relay's tunnel to the receiver still limits
what it can deliver (see Through Relays).

## Path MTU

A tunnel's packets are larger than the IP packets they carry: 32 bytes of data packet overhead,
and through a relay another 51 (plus padding). With the default TUN MTU of 1420 bytes, a direct
tunnel fills a 1500-byte IPv6 path exactly (40 bytes IPv6, 8 UDP, 32 Weft). Many paths take less
(mobile networks often 1440 bytes, PPPoE 1492, tunnels in the path less still), and a path that
takes less either answers too large packets with ICMP Packet Too Big, to the sender of the
*outer* packet, or drops them silently (a "black hole"). Neither reaches the application that
sent the packet inside: its TCP connection keeps sending segments too large for the path, and
hangs. Routers that clamp TCP's MSS, which hides the problem for plain TCP on many paths, can't
see into a tunnel. So a node finds out itself what each tunnel's path takes, and tells the
operating system, with Packet Too Big (IPv4: Fragmentation Needed) for packets that are too
large, written back into its TUN device as if it came from the destination. The operating system
keeps that limit for the destination for a while (Linux: 10 minutes), so it only applies towards
peers whose paths need it.

All limits below are in payload bytes: what a data packet on the path may carry, padding included
(the largest IP packet that fits). The TUN MTU is the most any path is allowed; a path's limit
only ever lowers it.

### Sending

Nodes don't let the operating system fragment their datagrams, and ignore its view of the path
MTU (on Linux, `IP(V6)_PMTUDISC_PROBE`): a fragmented datagram is lost as a whole if one
fragment is, fragments are often dropped (by firewalls, NATs, mobile networks), and the
operating system's view only comes from Packet Too Big, which a black hole never sends.

When an IP packet (or a segment of a superpacket) is larger than its tunnel's limit, the node
answers it with Packet Too Big for the limit, or for IPv4 packets without Don't Fragment, splits
it into IPv4 fragments that fit. Through a relay, the limit is also the relay tunnel's own limit
minus 51. IPv6 can't be asked to use less than 1280 bytes: on a path that takes less, IPv6
packets of up to 1280 bytes are split into fragments of the tunnel (see Fragmented Packets).

### Fragmented Packets

IPv6 requires every link that can't carry 1280-byte packets in one piece to fragment and
reassemble them below IPv6 (RFC 8200, section 5); for IPv6, a tunnel is such a link. So a node
splits an IPv6 packet of at most 1280 bytes that's larger than its tunnel's limit into
fragments, each sent as the payload of its own data packet (with its own counter, padded like
any other payload):

| Offset | Size | Field                                                       |
|--------|------|-------------------------------------------------------------|
| 0      | 1    | `0x30` (more fragments follow) or `0x31` (the last fragment) |
| 1      | 3    | Packet ID (u24, little-endian)                              |
| 4      | 2    | Offset of this fragment's data in the packet (u16, little-endian) |
| 6      | 2    | Length of this fragment's data (u16, little-endian)          |
| 8      | n    | Data                                                        |

Senders count packet IDs per tunnel direction, and split a packet into as few fragments as fit
the limit, of about equal size. Nothing else is fragmented this way: larger IPv6 packets get
Packet Too Big for 1280, and IPv4 packets are handled as above. A fragment of a superpacket's
segment is just a fragment of that segment.

The receiver reassembles a tunnel's packets after decrypting them, so only the peer can fill its
buffers: at most 4 packets per tunnel at a time (a further one replaces the oldest), each for at
most a second. The data is copied to its offset; a fragment whose data extends beyond 1280
bytes, overlaps another fragment's, or disagrees with the last fragment about where the packet
ends drops the whole packet, as do fragments with no data. A packet is complete once the last
fragment and all bytes before its end have arrived. It must be an IPv6 packet whose length
matches; it is then handled like any IP packet that arrived in one piece (address checks,
firewall). Fragments are fragments of IP packets only: not of control messages, relayed
datagrams or other fragments. Each tunnel reassembles on its own, so packets aren't reassembled
across a rekey.

### Probing

A node probes the path its tunnel currently uses, with Probes that have a sequence number (see
Control Messages), padded to the size to try. The peer answers each with a small ProbeAck along
the same path. A round sends a few Probes at once: one unpadded, which tells a path or a peer
that's down from a path that drops large packets, and up to six of different sizes. After a
round (three round trips of the unpadded Probe, at least 100 ms, at most a second), every size
that was acknowledged works, and every size that wasn't is taken to be too large. If the
unpadded Probe isn't acknowledged either, the round tells nothing, and the next one waits longer
(doubling up to 10 minutes).

- A new path (a new tunnel, or a tunnel that moved) starts at the TUN MTU: its first round, 200
  ms after the tunnel is established (so that the peer has installed it), tries that alone. Most
  paths take it, and that's all.
- If not, rounds search between the largest size that worked and the smallest that didn't,
  until they are at most 16 bytes apart, which takes a few rounds (usually well under a second
  in all). Only then does the tunnel use the new limit, so that the operating system isn't told
  one smaller size after another (it keeps each for minutes).
- While a tunnel carries data, its path is checked again every 10 minutes: a round with the
  current limit and the TUN MTU, followed by a search if needed. This finds paths that became
  smaller without any Packet Too Big, and paths that became larger.

Nodes keep what they found for the last few paths to each peer, and use it again when a tunnel
returns to one.

### Packet Too Big

A node also reads the ICMP errors its datagrams cause (on Linux, from the socket's error queue,
`IP(V6)_RECVERR`). A Packet Too Big (IPv4: Fragmentation Needed) names the MTU of the hop the
datagram didn't fit through; minus the IP and UDP headers and the data packet overhead, that is
the payload size it claims the path takes.

Nothing can authenticate a Packet Too Big: the router that sends it shares no key with anyone.
The best a node could check is that it quotes one of its own packets, which only proves that its
sender saw that packet, and anyone on the path sees them all. So a Packet Too Big from the network
changes no limit itself. It starts a round right away (instead of at the next check, which could be
minutes away) that probes the size it names, the current limit and the largest size, and only the
Probes, which the tunnel authenticates, decide (as datagram packetization layer path MTU
discovery, RFC 8899, treats it):

- If the current limit gets through, the Packet Too Big was false (or the path grew again), and
  nothing changes.
- If it doesn't, the largest size that did becomes the limit at once (usually exactly the one the
  Packet Too Big named), and rounds search for more room between that and the current limit. If
  nothing but the small Probe got through, they search below the size it named.

So a forged Packet Too Big costs a round of Probes, never a smaller limit, and a real one lowers
the limit within one round (three round trips, 100 ms to 1 s). Such rounds start at most once
every 5 seconds per path. One that would start sooner waits, rather than being dropped, so forged
ones can't hide a real one: it starts at most 5 seconds late, probing the smallest size any
Packet Too Big named in the meantime.

To keep strangers from starting rounds on every tunnel, a Packet Too Big from the network only
counts if it quotes a data packet of one of the node's tunnels to its destination: the tunnel's ID
as the peer knows it, and a counter the node sent in the last 10 seconds. Tunnel IDs needn't be
secret (an implementation may allocate them in sequence): an attacker who guesses one gains a round
of Probes, nothing more.

Errors for datagrams too large for the node's own network interface come from its own system, not
the network: they lower the limit right away, and the next round confirms it (searching below it
if even that's too large).

### Through Relays

A relayed tunnel's path has two legs, A to R and R to B, and its Probes cross both. An ICMP error
about the second leg only reaches R, though, which lowers the limit of its own tunnel to B. So R
tells the senders with RelayTooBig (see Control Messages): `overlay` is B, and `size` the limit
minus 19, the largest inner datagram (with its 19 bytes of relaying in front) it can deliver to
B. It needs nothing to quote, so it doesn't wait for another datagram:

- When the limit of R's tunnel to B drops (by Packet Too Big or probing), R sends RelayTooBig
  right away to every node with an open relay connection to B (see Registration).
- When R gets a datagram from A to forward to B whose relayed form is larger than that limit, it
  forwards it anyway (its limit may be up to 16 bytes too low, see Probing), and sends A
  RelayTooBig, at most once per second for each pair of nodes. This covers a RelayTooBig that
  was lost, and connections opened after the limit dropped. A datagram whose relayed form is
  larger than R's tunnel to B ever carries (its largest payload, from the TUN MTU), R drops: the
  key limits of that tunnel assume no larger packets (see Key Limits).

A RelayTooBig counts only if it arrives through the tunnel to R, and A's tunnel to B currently
goes through R; it then lowers that tunnel's limit like a Packet Too Big (to `size` minus the
data packet overhead, at least 512 bytes), and the next round confirms it. The relay tunnel
authenticates it, and a relay could drop the datagrams anyway. The datagram that showed the leg
to be smaller is usually lost; from then on, packets that are too large are answered with
Packet Too Big through the TUN device.

### Handshakes

Handshake packets don't depend on the TUN MTU: with 1200 bytes of fragment payload, they fit
into 1280-byte IPv6 packets, which every IPv6 path takes (1100 bytes through relays, see
Fragments). A handshake uses smaller fragments only if path MTU discovery found one of its paths
to take less (e.g. on a rekey): at most as much as a data packet's payload on the path, since
handshake and data packets have the same overhead.

IPv4 guarantees much less, so when none of the full fragments of message 1 is acknowledged for
three retransmissions (3.5 s with the recommended timers) and one of the handshake's paths is
IPv4 (directly, or to a relay), the initiator starts over with a new handshake with smaller
fragments: 1000 bytes, then 512, which fits IPv4's minimum of 576 bytes. A message's fragments
can't change size, since the receiver learns it from the first one. Over IPv6 only, a handshake
just keeps retrying: smaller fragments wouldn't help.
