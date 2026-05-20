# Weft

Weft is an overlay network. It establishes encrypted and authenticated connections
between all peers in the network. Trust is established using a central certificate
authority. Peers discover each other using lighthouses.

> [!CAUTION]
> Weft is not ready for use yet. There are many sharp edges (like terrible logging),
> and there are several cases where the client still panics. Also, there are important
> features missing (like firewalls), and it is completely unoptimized.

## Roadmap

- [ ] Hardening and security review
- [ ] Performance optimization and parallelization
- [ ] DNS integration
- [ ] Underlay path selection

## Testing in Docker

```
sudo docker run -it --rm --volume=/dev/net/tun:/dev/net/tun --cap-add=NET_ADMIN --volume .:/weft debian bash
```
