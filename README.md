# Weft

Weft is an overlay network, similar to [Nebula](https://github.com/slackhq/nebula).
It establishes encrypted and authenticated connections between all peers in the network.
Trust is established using a central certificate authority, and peers discover each other
using lighthouses. In contrast to Nebula, Weft uses a custom handshake protocol using
post-quantum cryptography, both for key encapsulation (ML-KEM-768 + X25519) and signatures
(ML-DSA-44 + Ed25519). This makes Weft resistant against attacks from quantum computers,
both now (against harvest now, decrypt later) and once they actually exist (to protect
authentication).

> [!CAUTION]
> Weft is not ready for use yet. There are many sharp edges (like terrible logging),
> there are still cases where it panics (e.g. on I/O errors), and there has not been
> any significant security review of Weft. DO NOT USE IT for
> anything that matters!

The wire format and protocol are described in [docs/wire-format.md](docs/wire-format.md).

## Roadmap

- [ ] External routes
- [ ] Explicit Congestion Notification Support
- [ ] Relays
- [ ] Hardening and security review
- [x] Performance optimization and parallelization

## Testing in Docker

```
sudo docker run -it --rm --volume=/dev/net/tun:/dev/net/tun --cap-add=NET_ADMIN -w /weft -v .:/weft debian bash
```
