# dsse-envelope-check

Validate DSSE envelopes offline and verify trusted P-256 signature quorums.

[![Checks](https://github.com/bde-labs/dsse-envelope-check/actions/workflows/checks.yml/badge.svg)](https://github.com/bde-labs/dsse-envelope-check/actions/workflows/checks.yml) ![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue) ![Zero dependencies](https://img.shields.io/badge/dependencies-zero-green) ![MIT](https://img.shields.io/badge/license-MIT-blue)

## Quickstart (30 seconds)

Run these commands from a checkout containing the bundled samples:

```sh
uvx --from git+https://github.com/bde-labs/dsse-envelope-check dsse-envelope-check samples/official-vector-envelope.json --keys samples/official-vector-keys.json
pipx install git+https://github.com/bde-labs/dsse-envelope-check
dsse-envelope-check samples/official-vector-envelope.json --keys samples/official-vector-keys.json
python3 -B -m dsse_envelope_check samples/official-vector-envelope.json --keys samples/official-vector-keys.json
```

The last command prints:

```text
Verdict: pass
Verification: verified
PAE SHA-256: 217751fac2c4f14edb2c9297fbc34abcb016ba88e74757e875ec4ac16fb6b6a1
```

Verify a two-key quorum with:

```sh
python3 -B -m dsse_envelope_check samples/multisig-2of2-envelope.json --keys samples/multisig-keys.json --threshold 2 --json
```

The report has verdict `pass`, PAE length 97, and accepted keys `alpha` and `beta`. Use `--expected-payload-type` for an exact type and `--payload-file` for exact payload bytes. `--strict` makes warnings fail. Exit codes are 0 for pass or non-strict warning, 1 for failure, and 2 for input or usage errors. Without keys, verification is skipped.

## What it checks

The tool checks envelope structure, canonical RFC 4648 Base64, payload type specificity and URI or MIME normalization. It computes canonical PAE using UTF-8 byte lengths, flags character/byte length divergence, and compares optional payload files byte for byte. Pure-Python ECDSA P-256 verification counts unique trusted keys toward a threshold. It avoids three common `signing_spec.py` pitfalls: counting characters instead of UTF-8 bytes, treating key IDs as proof of identity, and counting repeated signatures from one key toward a quorum.

## Scope and non-goals

There is no signing or key generation. Verification supports only ECDSA P-256 with SHA-256. It does not validate X.509, Fulcio, Rekor, or SLSA policy. Public keys are supplied explicitly in the JSON keyset.

## Contributing

Issues, synthetic fixtures, and pull requests are welcome. Run `bash check` before submitting changes.
