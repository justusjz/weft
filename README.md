# Weft

Weft is an overlay network, similar to [Nebula](https://github.com/slackhq/nebula).
It establishes encrypted and authenticated connections between all peers in the network.
Trust is established using a central certificate authority, and peers discover each other
using lighthouses. In contrast to Nebula, Weft uses a custom handshake protocol using
post-quantum cryptography, both for key encapsulation (MLKEM768 + X25519) and signatures
(MLDSA65 + Ed25519). This makes Weft resistant against attacks from quantum computers,
both now (against harvest now, decrypt later) and once they actually exist (to protect
authentication).

> [!CAUTION]
> Weft is not ready for use yet. There are many sharp edges (like terrible logging),
> and there are several cases where the client still panics. There has not been any
> significant security review of Weft, and it is very unoptimized. DO NOT USE IT for
> anything that matters!

## Roadmap

- [ ] Packet format refactor
- [ ] External routes
- [ ] Explicit Congestion Notification Support
- [ ] Relays
- [ ] Hardening and security review
- [ ] Performance optimization and parallelization

## Testing in Docker

```
sudo docker run -it --rm --volume=/dev/net/tun:/dev/net/tun --cap-add=NET_ADMIN -w /weft -v .:/weft debian bash
```
