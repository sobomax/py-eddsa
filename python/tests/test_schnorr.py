import unittest
from unittest.mock import patch

from eddsa import (
    schnorr_public_key as public_key,
    schnorr_prove as prove,
    schnorr_verify as verify,
    schnorr_validate_public_key as validate_public_key,
    schnorr_validate_secret as validate_secret,
)

L = 2**252 + 27742317777372353535851937790883648493
SECRET = (3).to_bytes(32, 'little')
PUBLIC = public_key(SECRET)


def frame(commitment):
    return b'py-eddsa Schnorr test\0' + PUBLIC + commitment + b'message'


class TestSchnorr(unittest.TestCase):
    def test_proof_and_challenge_framing(self):
        with patch('eddsa._schnorr.token_bytes',
                   return_value=(1).to_bytes(64, 'little')):
            proof = prove(SECRET, frame)
        # With nonce 1, R is the RFC 9496 generator encoding.
        self.assertEqual(proof[:32].hex(),
                         'e2f2ae0a6abc4e71a884a961c500515f58e30b6aa582dd8db6a65945e08d2d76')
        seen = []

        def record(commitment):
            seen.append(commitment)
            return frame(commitment)

        self.assertTrue(verify(PUBLIC, proof, record))
        self.assertEqual(seen, [proof[:32]])
        self.assertFalse(verify(PUBLIC, proof, lambda r: frame(r) + b'!'))
        self.assertFalse(verify(public_key((4).to_bytes(32, 'little')), proof, frame))
        self.assertFalse(verify(PUBLIC, proof[:32] + L.to_bytes(32, 'little'), frame))
        self.assertFalse(verify(PUBLIC, b'\xff' * 32 + proof[32:], frame))
        self.assertFalse(verify(bytes(32), proof, frame))
        with self.assertRaisesRegex(TypeError, 'must return bytes'):
            verify(PUBLIC, proof, lambda _: 'not bytes')

    def test_invalid_secret(self):
        for secret in (bytes(32), L.to_bytes(32, 'little'), b'\x01'):
            for check in (validate_secret, public_key, lambda key: prove(key, frame)):
                with self.subTest(secret=secret, check=check), self.assertRaises(ValueError):
                    check(secret)

    def test_invalid_public_key(self):
        for key in (bytes(32), b'\xff' * 32, b'\x01'):
            with self.subTest(key=key), self.assertRaises(ValueError):
                validate_public_key(key)

    def test_nonce_retry(self):
        entropy = [bytes(64), L.to_bytes(64, 'little'), (5).to_bytes(64, 'little')]
        with patch('eddsa._schnorr.token_bytes', side_effect=entropy) as rng:
            proof = prove(SECRET, frame)
        self.assertEqual(rng.call_count, 3)
        self.assertTrue(verify(PUBLIC, proof, frame))
        with patch('eddsa._schnorr.token_bytes', return_value=bytes(64)) as rng:
            with self.assertRaisesRegex(OSError, 'fresh scalar generation failed'):
                prove(SECRET, frame)
        self.assertEqual(rng.call_count, 1024)
