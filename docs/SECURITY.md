# Security Policy

Weft is young: it hasn't had an independent security review yet. Its handshake is proven secure in
a symbolic Tamarin model
([verification/weft.spthy](https://github.com/justusjz/weft/blob/main/verification/weft.spthy)),
the code that handles what peers send is fuzzed, and it has been through several security reviews
of our own. Reports are very welcome, and so are fixes.

## Reporting a vulnerability

Please report vulnerabilities privately through GitHub's
[private vulnerability reporting](https://github.com/justusjz/weft/security/advisories/new),
not in public issues or pull requests.

Helpful things to include:

- what is affected (handshake, data plane, lighthouse, relay, firewall, configuration, ...)
- how to reproduce it, ideally with a configuration or a proof of concept
- what an attacker can achieve, and from which position (on-path, a peer with a valid
  certificate, a lighthouse, a relay, ...)
- a suggested fix, if you have one

You'll get a reply once the report has been read. We'll then agree on a fix and a disclosure
date together.

## Supported versions

Until Weft reaches 1.0, only the latest commit on `main` receives security fixes.

## Sending fixes upstream

If you run Weft, perhaps with your own changes, and fix a security problem in it, please send
the fix back, even if you can't share the rest of your changes. Every Weft network benefits
from it. Use a private report for the fix, then it can be released together with an advisory.
