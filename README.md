# Weft

## Safety of handshake selection

Each handshake gets a timestamp, which is the maximum of the two timestamps sent
by the peers during the handshake. When initiating, the peer increases its timestamp,
so initiations from the same peer have monotonic timestamps. After committing a
handshake, each peer's logical clock is updated to be higher than the handshake's
timestamp.

The following proves that after a cert change, a handshake containing the new certificate
will always win:

If only B initiates, there is no concurrent handshake, nothing else that can win.
Since the current handshake is done, B's new handshake will necessarily have a
greater timestamp.

Let's say A initiates.
There are two options:
1. A initiates before the cert change. Then, there are two options:
  1.1 B responds before the cert change. This handshake does not carry the up-to-date cert, but B will attempt to handshake again. This handshake obviously arrives at A after A has initiated the first time, so it gets a higher timestamp (because timestamps are incremented on initiation).
  1.2 B responds after the cert change. The handshake carries the up-to-date cert, so we don't need to worry about anything else.
1.2 A initiates after the cert change. Then, B necessarily responds after the cert change, so the handshake carries the up-to-date cert.
