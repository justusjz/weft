Files written by Weft 0.1.6, which encoded CBOR with ciborium (map keys in
the order of the struct fields, not sorted). Tests check that later versions
still read them.

The keys are test fixtures, public on purpose: never use them for anything
else. Made with:

    weft ca --unencrypted --name "fixture CA"
    weft keygen --out node
    weft sign --ca-key ca.key --public-key node.pub --name node-a \
        --addresses fd00::2/64,10.42.0.2/24 --groups ops,web --valid-for 36500d --out node
    weft cert --public-key node.pub --name node-u --addresses fd00::3/64 \
        --valid-for forever --out unsigned

ca-encrypted.key holds ca.key, encrypted by 0.1.6's `encrypt_key` with the
passphrase in `passphrase`, but with cheap Argon2 parameters (64 KiB, one
iteration, one lane) rather than `weft encrypt-key`'s, so that the test
stays fast.
