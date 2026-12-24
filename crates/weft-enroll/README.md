# weft-enroll

Weft's enrollment protocol ([docs/enrollment.md](../../docs/enrollment.md)) as a library, for
enrollment servers other than the reference one (`weft-server`): the messages, certificates and
signatures, and the server's state machine. Weft's own server and clients use it too.

What it doesn't do is up to the server that uses it:

- HTTP and TLS,
- the database (behind the `storage::Storage` trait),
- signing users in (OIDC or anything else), and the pages for it,
- the network's settings (where they come from, e.g. split DNS zones per device group),
- administration (creating enrollment codes, removing devices, ...: methods of `Server`).

The API is **not stable**. The crate isn't on crates.io; depend on it through git, pinned to a
revision, and expect changes when you move the pin:

```toml
[dependencies]
weft-enroll = { git = "https://github.com/justusjz/weft", rev = "<commit>" }
```

## A server

`examples/server.rs` is a complete one in a single process, without HTTP:
`cargo run --example server [<CA key file>]`.

1. **The CA's key**: `files::decode_ca_key` reads a key file as `weft ca` (or
   `weft encrypt-key`) writes it, asking for the passphrase only if it's encrypted. The server
   signs certificates and bundles with it, in process.
2. **`server::Settings`**: the URL devices use (exactly as in invites), the CAs bundles list
   (the signing CA among them), the overlay networks (`AddressRange`: certificates get the
   network's prefix length, addresses come from its `pool`, e.g. a /64 of a /48), reserved
   addresses, lighthouses, relays, hosts, blocklist entries, split DNS (`dns_forward`), networks
   behind gateways (`routes`), `segments` (broadcast domains), how often devices poll (`machine_poll_interval` for machines), and
   the lifetimes. `Settings::check` tells whether the lists fit into bundles, and the pools into
   their networks.
3. **Storage**: anything that implements `storage::Storage`; see below.
4. **A `server::Directory`**: asked at every renewal whether a user may still renew, and with
   which groups (`Check::Allowed { groups }`), or has to sign in again (`Check::Reauth`). It
   gets the request's transaction, so a directory can keep its users in the same database.
   Devices enrolled with a code that has a `Grant::user` belong to that user too: the directory
   gives them their groups when they enroll, and decides at their renewals, so that removing a
   user's access in the directory stops all of their devices.
5. `Server::new(settings, ca_key, directory, storage)`.

A `Server` takes `&mut self` and isn't `Sync`. Everything it knows is in the storage (even the
key of its challenges), so any number of `Server`s on the same database (threads, processes,
replicas) work together: give each worker its own.

### HTTP

- `POST <url>/v1/enroll`, `/v1/collect`, `/v1/config`, `/v1/renew` and `/v1/reauth`: pass the
  body to `Server::handle`, with the time and the client's IP address in a `Context`, and answer
  with status 200, `Content-Type: application/cbor` and what it returns, errors included. Read at
  most `message::MAX_REQUEST` bytes of the body. The IP address limits pending enrollments per
  address, and says whose makes room once there are too many; behind a reverse proxy, take it
  from the proxy's header.
- `GET <url>/sign-in/<enrollment, in hex>`: the page where a user signs in for a pending
  enrollment (see "Signing In" in docs/enrollment.md). `Server::pending_info` says what's being
  enrolled (and whether it's a device whose user signs in again); after signing the user in, call
  `Server::signed_in` with the `server::User` and show the hand-back code it returns, with the
  warning the protocol asks for. `SignInError::WrongUser`: another user than the device's signed
  in again for it.

### Administration and upkeep

- `create_code` makes an enrollment code for a `Grant` (name, groups or a user, fixed addresses
  or not, expiry), or says what's wrong with its fixed addresses (each in another network, in their
  order, with its prefix length, and free; reserved ones and those outside the pools are
  fine); `invite` makes the `weft://enroll?...` link with or without a code (set its `machine`
  for a machine's code).
- **Machines** (`Grant::machine`) belong to nobody, and let the server manage their firewall:
  whoever enrolls one has to agree to that, and it stays one until it's enrolled again.
  `set_rules` sets the rules of one, which it applies besides its own; it also serves the
  `Settings::routes` that have it as `gateway` (it gets the rules for that by itself, see
  `gateway_rules`). It polls every `machine_poll_interval`, so changes arrive soon, and
  `DeviceSummary::up_to_date` tells once it has them.
- `set_segments` puts a device into some of `Settings::segments`.
- `devices`, `set_groups`, `remove`, `require_reauth` (a user has to sign in again on all of
  their devices, e.g. when the identity provider says so), `audit_log`, `note`.
- Call `maintain` every minute or so (the reference server does): it forgets expired pending
  enrollments and nonces (requests don't, to keep their transactions small and free of
  conflicts), and puts the old keys of devices whose groups changed into every bundle's
  blocklist once they're due. Once per minute across all replicas is enough; more is harmless.
- `transaction` runs a closure with the directory in one of the storage's transactions.
- Settings changes: `set_settings`. If anything bundles carry changed (URL, CAs, lighthouses,
  relays, hosts, blocklist entries, split DNS, routes, segments, poll intervals), every device gets a new bundle at
  its next poll; otherwise they'd keep the old one until it's half expired. With replicas, each
  one calls it once it has the new settings (the last call makes sure no bundle from old ones
  stays current). If the settings changed while no server ran, call `settings_changed`: a new
  `Server` doesn't know what the last one had.

## Storage

`storage::Storage` begins transactions; `storage::Transaction` is what the server reads and
writes in one. The traits' documentation says what each method must do, and what transactions
must guarantee: serializable (two requests interleaving could e.g. enroll two devices with one
key), nothing changed unless committed, and durable once `commit` returns.

The server stores enrollment codes under their hashes (`server::code_key`: SHA-256, in hex), so
that a copy of the storage doesn't enroll devices. A storage only sees those. Codes it has from
before, under the codes themselves, still work until they expire: the server looks a code up
both ways for now (see [planned breaking changes](../../docs/breaking-changes.md)).

A transaction that conflicts with another and was rolled back (PostgreSQL's serialization
failure, say) returns `StoreError::conflict`: the server runs it again, up to 4 times, and then
answers `busy`, which devices retry after 2 seconds. Only for errors that certainly stored
nothing: a commit with an unknown outcome (a lost connection) is an ordinary `StoreError::new`.
The `Directory` and closures passed to `Server::transaction` may run more than once for that
reason.

Each `Transaction` method is a query, and against a remote database a round trip. The server
keeps them few (`MemoryStorage::calls` counts them, and a test pins the numbers): two for an
unchanged poll (`key_state`, `add_nonce`), four for a poll with a new bundle (`bundle_inputs`
and `put_device` too), eight for a renewal, one more (`put_device`) for a machine's first poll
with a new bundle, plus `begin` and `commit`, and whatever the
`Directory` reads. That's with a storage that implements the coarser reads `key_state` and
`bundle_inputs` itself, in one query each; their defaults call the finer methods (four and three
calls).

`storage::MemoryStorage` keeps everything in memory (for tests, and as an example); Weft keeps
it in SQLite (`src/enroll/store.rs` in the Weft repository, with the feature `rusqlite` for its
errors). With the feature `testing`, `storage::conformance` checks a storage against the traits'
documentation, and `server::testing` has a test server and devices that enroll with it:

```rust
#[test]
fn my_storage_conforms() {
    weft_enroll::storage::conformance(|| MyStorage::new_empty());
}
```

## Features

- `rusqlite`: `From<rusqlite::Error> for StoreError`.
- `testing`: test helpers (`storage::conformance`, `server::testing`, `SigningKey::generate`).
  Not for real builds.
