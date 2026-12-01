"""Ristretto255 Schnorr proofs with caller-defined challenge framing."""

from hashlib import sha256
from secrets import token_bytes

from ._eddsa import (
    SCALAR_LEN,
    ristretto255_base,
    ristretto255_is_canonical,
    ristretto255_verify,
    sc_add32,
    sc_is_canonical,
    sc_mul32,
    scalar_reduce_hash,
    scalar_reduce_wide,
)

_ZERO = bytes(SCALAR_LEN)


def schnorr_validate_secret(secret):
    """Raise ValueError unless secret is a canonical nonzero scalar."""
    if not isinstance(secret, bytes) or len(secret) != SCALAR_LEN:
        raise ValueError('must be exactly 32 octets')
    if not sc_is_canonical(secret):
        raise ValueError('is not a canonical scalar (< L)')
    if secret == _ZERO:
        raise ValueError('is the zero scalar: not an acceptable private key')


def schnorr_validate_public_key(public_key):
    """Raise ValueError unless public_key is a canonical nonidentity point."""
    if not isinstance(public_key, bytes) or len(public_key) != SCALAR_LEN:
        raise ValueError('must be exactly 32 octets')
    if not ristretto255_is_canonical(public_key):
        raise ValueError('is not a canonical ristretto255 encoding')
    if public_key == _ZERO:
        raise ValueError('is the identity point: not an acceptable authentication key')


def schnorr_public_key(secret):
    """Derive a public key from a canonical nonzero secret scalar."""
    schnorr_validate_secret(secret)
    return ristretto255_base(secret)


def _fresh_scalar():
    for _ in range(1024):
        scalar = scalar_reduce_wide(token_bytes(64))
        if scalar != _ZERO:
            return scalar
    raise OSError('fresh scalar generation failed (all zero)')


def _challenge(encode_challenge, commitment):
    framed = encode_challenge(commitment)
    if not isinstance(framed, bytes):
        raise TypeError('challenge encoder must return bytes')
    return scalar_reduce_hash(sha256(framed).digest())


def schnorr_prove(secret, encode_challenge):
    """Return a 64-byte Ristretto255/SHA-256 proof R || s with a fresh nonce.

    encode_challenge(R) must return the protocol's domain-separated bytes
    binding R, the public key, and the statement being proved. The same
    framing is required for verification. Keep keys specific to the protocol.
    """
    schnorr_validate_secret(secret)
    nonce = _fresh_scalar()
    commitment = ristretto255_base(nonce)
    challenge = _challenge(encode_challenge, commitment)
    return commitment + sc_add32(nonce, sc_mul32(challenge, secret))


def schnorr_verify(public_key, proof, encode_challenge):
    """Verify a Ristretto255/SHA-256 proof with the prover's framing.

    Malformed keys/proofs return False; errors in the encoder propagate.
    """
    if (not isinstance(public_key, bytes) or len(public_key) != SCALAR_LEN
            or not isinstance(proof, bytes) or len(proof) != 2 * SCALAR_LEN):
        return False
    commitment, response = proof[:SCALAR_LEN], proof[SCALAR_LEN:]
    challenge = _challenge(encode_challenge, commitment)
    return ristretto255_verify(public_key, commitment, response, challenge)
