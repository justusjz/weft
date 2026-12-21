# A ProVerif model of enrollment, extracted from the code

Like the handshake model one directory up, this one is extracted from the
code with [hax](https://github.com/cryspen/hax) and checked with
[ProVerif](https://proverif.inria.fr/). It covers one property of the
enrollment protocol (docs/enrollment.md), the one that past denial-of-service
bugs broke: **a device can't be removed for a conflict unless one of its keys
leaked**, whatever an interceptor that breaks TLS does. It's a first model:
enrolling, signing in, bundles and their checks aren't in it (see Scope).

## How it works

- `extract.sh` runs hax on two decisions, which the code keeps free of the
  database and of closures for it:
  - the server's, on a request's key (`key_verdict` in
    crates/weft-enroll/src/server.rs, with `renewal_retry` and
    `Challenges::fresh`): current key, a retried renewal, a replaced key
    without a fresh challenge (ask for one), or a conflict (remove the
    device). `Op::current` calls it and carries out what it says;
  - the client's, on its next request (`renews` in src/enroll/agent.rs):
    while a new key waits for its certificate, every request is that
    Renew again.
- `enroll.pvl` models by hand what the extraction leaves out (it replaces
  the extracted `missingdecl.pvl`): fingerprints (collision-resistant),
  `PublicKey`'s `==`, the challenges' bytes and MAC, and their lifetime
  (not modelled: every challenge counts as recent, which only allows more
  removals).
- `roles.m4.pvl` has the roles (expanded with `m4 -P`):
  - the **server** keeps the device's record (`KeyRecord`, and the keys it
    replaced) in a cell, a private channel. It verifies requests, calls
    `key_verdict`, and renews, removes or answers with a bundle as
    `Op::current` and `Op::renew` do; its clock is the attacker's choice
    at every request, i.e. **clocks may differ between requests**, as with
    replicas whose clocks are apart, or a clock that's set back;
  - the **device** is enrolled with a key and makes `STEPS` requests (2 by
    default), Renew or Config as `renews` decides. The attacker decides
    when a renewal is due, which challenge goes into each request (the
    client takes the latest from any answer, and answers aren't signed),
    and every answer but a bundle signed by the CA: it can drop them, and
    make up `reauth`. Each of the device's keys can be revealed at any
    time (theft, or a restored backup).
- `removal.pv` has the queries, `check.sh` runs them and compares the
  verdicts with the expected ones, and `mutants.py` breaks the code and
  expects the main query to fail.
- `small_nats.py` cuts hax's bridge between its integer literals and
  ProVerif's `nat` down to the times the model uses (0 to 3). The extracted
  comparisons go through it, and its 17 cases per operand made ProVerif's
  clauses multiply: about 14 minutes instead of 15 seconds.

## What is proved

**No removal without a leaked key, unless the server's clock went back.**
When the server removes the device for a conflict, either one of the
device's keys was revealed, or the request that removed it:

- was signed by the device **before it started** the renewal the server
  processed last (the honest device never signs anything with a key once
  it started replacing it, except retries of that Renew, which the server
  takes as such), and
- carries a challenge whose time is **later than** the server's time at
  that renewal.

With one server whose clock never goes back, the second can't follow from
the first: the device got the challenge before it signed the request,
before it started the renewal, before the server processed it. So the
property is: *no removal without a leaked key, as long as challenge times
and renewal times come from one clock that never goes back.*

That condition matters. With replicas whose clocks are apart, the attack is
real; `replicas_with_clocks_apart_let_a_held_request_remove_the_device` in
server.rs shows it on the real server, with 90 seconds between the clocks:
the device gets a challenge from the replica ahead, an interceptor holds
back its next request, the device renews a minute later at the replica
behind, and the held request removes it. A clock set back works the same.
The skew needed is the time between the held request and the Renew: at
least a minute with the reference client.

The mutants each make the main query fail:

| Mutant | Breaks |
|--------|--------|
| `server_challenge_before_renewal` | a challenge from before the last renewal counts as fresh (`time > after` dropped) |
| `server_no_challenge` | no fresh challenge needed for a removal |
| `server_no_renewal_retry` | a retried Renew (its answer lost) counts as a conflict |
| `client_polls_while_renewing` | the client polls with its old key while its new key waits (e.g. after a made-up `reauth`) |

## What isn't proved

- **Reachability.** The other two queries (removal without a leaked key at
  all, and that the device can renew) end in "cannot be proved": ProVerif
  finds derivations, but can't make them into traces. Its derivations read
  old values of the server's cell, which a real trace can't, and
  `[precise]` on the server's input, which would help, makes the analysis
  run for more than half an hour. That the main query isn't vacuous rests
  on the mutants (each makes a removal without the two conditions
  derivable) and on the Rust test above.
- **Scope.** Enrolling (codes, signing in, hand-back codes, approval),
  reauth, bundles (their checks, serials, removal bundles), nonces and
  request times, groups, the renewal's timing (`renew_after`), and
  everything else `Op::answer` does are left out. The server's handling
  around `key_verdict` (reading the record, renewing, removing) is in
  `roles.m4.pvl`, by hand: a mutant there isn't caught by the extraction.
- **Bounds.** One device, `STEPS` requests (so at most `STEPS` renewals),
  times 0 to 3, and the server keeps at most two replaced keys (enough for
  the device's renewals; the attacker can only renew with a revealed key).

## Running

Set up hax and ProVerif as for the handshake model (see ../README.md; the
current hax also needs ProVerif 2.05, `opam install proverif`, which needs
`libgtk2.0-dev`). Then:

```
eval $(opam env --switch=hax)
verification/hax/enrollment/extract.sh
HAX_DIR=/path/to/hax verification/hax/enrollment/check.sh
HAX_DIR=/path/to/hax verification/hax/enrollment/mutants.py
```

The extraction takes about a minute, ProVerif about 15 seconds (with
`STEPS=3`, longer); the mutants about two minutes each.
