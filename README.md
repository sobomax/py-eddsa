# libeddsa · py-eddsa

A small C cryptography library with CPython bindings. It provides
[Ed25519](https://www.rfc-editor.org/rfc/rfc8032) signatures,
[X25519](https://www.rfc-editor.org/rfc/rfc7748) key agreement, and
[Ristretto255](https://www.rfc-editor.org/rfc/rfc9496) primitives for
Schnorr proofs. It is not a complete cryptographic toolkit: it does not
provide symmetric encryption, a key derivation function, or a secure-channel
protocol.

## Python quickstart

The Python package is called `eddsa` and supports CPython 3.8 and newer.
From the root of this checkout, install it into your Python environment:

```sh
python -m pip install ./python
```

A source build needs a C compiler and CPython development headers. It
compiles the C code into the extension, so you do not need a separate
libeddsa installation or CMake to install the Python package.

> The older `eddsa` 0.8.0 distribution on PyPI does not provide the API
> documented here. The checkout install above avoids picking up that version.

### Sign and verify with Ed25519

```python
from secrets import token_bytes

from eddsa import ED25519_KEY_LEN, ed25519_genpub, ed25519_sign, ed25519_verify

seed = token_bytes(ED25519_KEY_LEN)
public_key = ed25519_genpub(seed)
message = b"hello from py-eddsa"
signature = ed25519_sign(seed, public_key, message)

assert ed25519_verify(signature, public_key, message)
assert not ed25519_verify(signature, public_key, message + b"!")
```

The seed and public key are 32 bytes each; the signature is 64 bytes. Pass
the public key derived from the same seed to `ed25519_sign`.

### Agree on a shared secret with X25519

```python
from secrets import token_bytes

from eddsa import X25519_KEY_LEN, x25519, x25519_base

alice_secret = token_bytes(X25519_KEY_LEN)
bob_secret = token_bytes(X25519_KEY_LEN)
alice_public = x25519_base(alice_secret)
bob_public = x25519_base(bob_secret)

alice_shared = x25519(alice_secret, bob_public)
bob_shared = x25519(bob_secret, alice_public)
if alice_shared == bytes(X25519_KEY_LEN) or bob_shared == bytes(X25519_KEY_LEN):
    raise ValueError("invalid peer public key: all-zero shared secret")
assert alice_shared == bob_shared
```

`x25519` returns the raw 32-byte shared secret, not an application key.
Use a protocol that authenticates the peers, rejects an all-zero shared
secret, and feeds the result into a KDF with the protocol context.
`pk_ed25519_to_x25519` and `sk_ed25519_to_x25519` are also available for
protocols that explicitly require those conversions.

### Prove possession of a Ristretto255 key (1.0.0+)

The Schnorr helpers generate a fresh nonce internally and return a 64-byte
proof `R || s`. The caller supplies the protocol's challenge framing. Both
sides must use the same framing, binding the commitment `R`, the expected
public key, and the statement under a protocol-specific domain label. The
helpers hash those bytes with SHA-256 and reduce the digest modulo the group
order.

```python
from secrets import token_bytes

from eddsa import (
    schnorr_public_key,
    schnorr_prove,
    schnorr_verify,
    scalar_reduce_wide,
)

# Generate a separate, canonical nonzero scalar for this protocol.
secret = scalar_reduce_wide(token_bytes(64))
while secret == bytes(32):
    secret = scalar_reduce_wide(token_bytes(64))
public_key = schnorr_public_key(secret)
statement = b"example statement"


def encode_challenge(commitment):
    # Fixed-width public key and commitment, followed by one variable field.
    return b"example.org/key-proof/v1\x00" + public_key + commitment + statement


proof = schnorr_prove(secret, encode_challenge)
assert schnorr_verify(public_key, proof, encode_challenge)
```

This is example framing, not a wire standard. In an application the verifier
must obtain the expected public key from a trusted source and reconstruct the
statement and framing itself. For a live proof, bind a fresh verifier
challenge into the statement to prevent replay. Do not reuse keys across
protocols.

For key provisioning, `schnorr_validate_secret` and
`schnorr_validate_public_key` raise `ValueError` for invalid
keys. Lower-level APIs include `ristretto255_base`,
`ristretto255_is_canonical`, `ristretto255_verify`, `scalar_reduce_wide`,
`scalar_reduce_hash`, `sc_add32`, `sc_mul32`, and `sc_is_canonical`.

The legacy Python `eddsa_*` functions and `DH` remain compatibility aliases;
prefer the explicit algorithm names in new code.

To run the Python tests after installation:

```sh
python -m unittest discover -s python/tests
```

## Python performance

Sample throughput from [GitHub Actions][ci-benchmarks] with CPython 3.14,
in thousands of operations per second. Ed25519 and Schnorr benchmarks use
256-byte messages or statements, respectively.

| Runner / compiler | Ed25519 key derivation | Ed25519 sign | Ed25519 verify | X25519 agreement | Schnorr prove | Schnorr verify |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Linux x86-64 / GCC | 57.6 | 48.9 | 14.7 | 20.4 | 36.0 | 12.7 |
| macOS ARM64 / Clang | 57.3 | 47.4 | 14.5 | 18.8 | 31.3 | 13.6 |
| Windows x86-64 / MSVC | 22.4 | 20.6 | 5.7 | 7.7 | 17.8 | 5.2 |

[ci-benchmarks]: https://github.com/sobomax/py-eddsa/actions/runs/46813488282

## C library

The native API is declared in [`lib/eddsa.h`](lib/eddsa.h). The CMake build
produces a shared library and, by default, a static library. Build and test
with:

```sh
cmake -S . -B build
cmake --build build --config Release
ctest --test-dir build -C Release --output-on-failure
```

With CMake 4.x, add `-DCMAKE_POLICY_VERSION_MINIMUM=3.5` to the first
command since the project still declares an older policy version.

Distributed under the [Unlicense](LICENSE).
