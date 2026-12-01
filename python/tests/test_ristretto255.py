"""
Ristretto255 (RFC 9496) and scalar helper tests for the eddsa package.

Provenance:
- The A.1/A.2 vectors are from RFC 9496 and cross-checked against
  an independent bigint reference. Only the public eddsa API is used.
- BASE_VECTORS and RELS were computed by the same independent bigint
  reference (plain Python big integers; no production output is used
  as an expected value).
"""

import unittest

import eddsa

L = 2**252 + 27742317777372353535851937790883648493

A1 = [
    "0000000000000000000000000000000000000000000000000000000000000000",
    "e2f2ae0a6abc4e71a884a961c500515f58e30b6aa582dd8db6a65945e08d2d76",
    "6a493210f7499cd17fecb510ae0cea23a110e8d5b901f8acadd3095c73a3b919",
    "94741f5d5d52755ece4f23f044ee27d5d1ea1e2bd196b462166b16152a9d0259",
    "da80862773358b466ffadfe0b3293ab3d9fd53c5ea6c955358f568322daf6a57",
    "e882b131016b52c1d3337080187cf768423efccbb517bb495ab812c4160ff44e",
    "f64746d3c92b13050ed8d80236a7f0007c3b3f962f5ba793d19a601ebb1df403",
    "44f53520926ec81fbd5a387845beb7df85a96a24ece18738bdcfa6a7822a176d",
    "903293d8f2287ebe10e2374dc1a53e0bc887e592699f02d077d5263cdd55601c",
    "02622ace8f7303a31cafc63f8fc48fdc16e1c8c8d234b2f0d6685282a9076031",
    "20706fd788b2720a1ed2a5dad4952b01f413bcf0e7564de8cdc816689e2db95f",
    "bce83f8ba5dd2fa572864c24ba1810f9522bc6004afe95877ac73241cafdab42",
    "e4549ee16b9aa03099ca208c67adafcafa4c3f3e4e5303de6026e3ca8ff84460",
    "aa52e000df2e16f55fb1032fc33bc42742dad6bd5a8fc0be0167436c5948501f",
    "46376b80f409b29dc2b5f6f0c52591990896e5716f41477cd30085ab7f10301e",
    "e0c418f7c8d9c4cdd7395b93ea124f3ad99021bb681dfc3302a9d99a2e53e64e",
]

A2 = [
    "00ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
    "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "f3ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "0100000000000000000000000000000000000000000000000000000000000000",
    "01ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "ed57ffd8c914fb201471d1c3d245ce3c746fcbe63a3679d51b6a516ebebe0e20",
    "c34c4e1826e5d403b78e246e88aa051c36ccf0aafebffe137d148a2bf9104562",
    "c940e5a4404157cfb1628b108db051a8d439e1a421394ec4ebccb9ec92a8ac78",
    "47cfc5497c53dc8e61c91d17fd626ffb1c49e2bca94eed052281b510b1117a24",
    "f1c6165d33367351b0da8f6e4511010c68174a03b6581212c71c0e1d026c3c72",
    "87260f7a2f12495118360f02c26a470f450dadf34a413d21042b43b9d93e1309",
    "26948d35ca62e643e26a83177332e6b6afeb9d08e4268b650f1f5bbd8d81d371",
    "4eac077a713c57b4f4397629a4145982c661f48044dd3f96427d40b147d9742f",
    "de6a7b00deadc788eb6b6c8d20c0ae96c2f2019078fa604fee5b87d6e989ad7b",
    "bcab477be20861e01e4a0e295284146a510150d9817763caf1a6f4b422d67042",
    "2a292df7e32cababbd9de088d1d1abec9fc0440f637ed2fba145094dc14bea08",
    "f4a9e534fc0d216c44b218fa0c42d99635a0127ee2e53c712f70609649fdff22",
    "8268436f8c4126196cf64b3c7ddbda90746a378625f9813dd9b8457077256731",
    "2810e5cbc2cc4d4eece54f61c6f69758e289aa7ab440b3cbeaa21995c2f4232b",
    "3eb858e78f5a7254d8c9731174a94f76755fd3941c0ac93735c07ba14579630e",
    "a45fdc55c76448c049a1ab33f17023edfb2be3581e9c7aade8a6125215e04220",
    "d483fe813c6ba647ebbfd3ec41adca1c6130c2beeee9d9bf065c8d151c5f396e",
    "8a2e1d30050198c65a54483123960ccc38aef6848e1ec8f5f780e8523769ba32",
    "32888462f8b486c68ad7dd9610be5192bbeaf3b443951ac1a8118419d9fa097b",
    "227142501b9d4355ccba290404bde41575b037693cef1f438c47f8fbf35d1165",
    "5c37cc491da847cfeb9281d407efc41e15144c876e0170b499a96a22ed31e01e",
    "445425117cb8c90edcbc7c1cc0e74f747f2c1efa5630a967c64f287792a48a4b",
    "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
]

# (k, encode(k*G)) -- independent bigint reference, seed 20261120
BASE_VECTORS = [
    (4785730710043649442572369999454009368802492117894528960788840667918370006316, "cc423621beae4df4410ee81abe108fcfb7d01f6d931e8294518eeff883ade844"),
    (774562160524040215920175005376835732171903602256670300738911571997200721654, "2a898983e7de0941f7b54b63c15162f8cbe2742d0f57c1f1a7a97a13e814f604"),
    (5333916891211936961559488241224138167605275645920723867986444039101171641896, "a2a577b53faf10157ceda825b0affddd81a5758da164b5795a0e73630fa6140c"),
    (4569072994033413049718688511917289041018471593783531756352712679668891358451, "54317a08f2b3d857230977b56cb5f3278dc79e4323c79ae7f8f4332c6501df0b"),
]

# (A = enc(k*G), R = enc((s - c*k) mod L * G), s, c)
RELS = [
    ("ee934b8e19dfde00997af7a0a1b5fac5dc7ba457442b18e0cc3840c28f17d72d", "baafbe0a27da4cc0ab245f617db8d594bb6fd20247e7198302a220ee433e482d", 6647479648097126702069136011322668419385317744406508616131092795864537023655, 4762494631260080492904677125597857234879477471891886232407928911811039149415),
    ("c807f944cce68be86dff3b6c60fb10a280c9addf75efe9595c7e754121f7e426", "061782a2bce79b001ad73c77f0c53842072e4bd1edccd4409e3e44a89af6643c", 5440762122039309084953080709183196322478626258842823388676515820470426725540, 5157666742724428251073080293834913884745506364679569400245670761376379736011),
    ("0a1e6796e7a223bde86952bbe543f7185c7206a2bf19a1579338ab64a0769920", "300f590ea1ff15eee0903a6f007e2075f973c54c219942a1de27b4165ff14f11", 906372781922706468504096740692445056937056683529445813310231943076255393574, 2330193572973080849412747591681102757847036303349159680346978843571349619033),
    ("c0b65badbcede526b940d8bc78c669611a271cce45ffbf71912c05a352a0d50d", "a2e9d371fc4f7f67e3c0f8007cc61df8dda85b8753a781f16830169dbe168143", 498275020316457022105117736112306805360836730935908613015536583038448564240, 261638162821133466979079504574458227234597678370294676497501102794821816551),
    ("d2d32f0c4eae7aec50c6880bf0ae79dbcb75568d109fb2828a97793fa3188129", "946e918b99b4233232ed6084d046f809950b1a21656429aab562cbc61d69b15a", 7162152682949167159361013007884658456982002907344986394852545641840169290341, 5731474769813864637801582213591128636835227335580455538714980364263438817410),
    ("da720178de08a535d50d48a4ea45cef3dc9a77884c39c2f7acfbac223cfb0f5f", "c6ef6b4675cd8c6e1fdd46494a95311b5588b8fe9de9b8f123916f0529831325", 7138120203479779741592104676492071293150507668373508698030187189921455657789, 940236610090404639496225486410943980474374358182098225414256507727076980448),
    ("2c5ef71980cab379dbde2e51d2911ff8f76452c2ca40e81b6b4cf2af98bdad6b", "3efa10f9744fc041d85b7d7779f7d2083e83597eea8a0a8205a6e6ce6faf6462", 526855508217843095467645845586934023766438475755423818949684890200473398342, 6449927294241695096850914699663071800922084179112865594141212752375883770957),
    ("fcfd26796009470e5e8e11e74f561d8b72739115654369035c89c5f62e97924a", "1435a6d32333baeb167e463d4f8a8ae25fb96b8b98f652de008353a0f983a001", 1994353310542962110203356813779431399687079917205842746222473333522894747069, 535757137626508531039717462242036411582285920861576794909993941835263119173),
    ("1e7869c258e5c4c3410d0075343d442b3a145c6f992464a8b39636f291f68e0c", "b676bc4c266facb766c97824d34a6edc827b29d173e3908cc257bb908f117e21", 6779622114868117913613025530968900104761012575546784622766068153651625610355, 3913048879229028391068657562437595819921555088699413056983861529281095187499),
    ("3c1683b7418247888d825c70ed9fe658777d87f7d9744832a4ab1acda1ea2f1e", "446c9e19a40af3801e3008a679f7437996ef20d82b3ef7bdbed90a4d0aef861f", 2468752188150380661909106971585631795076437656612326916346610578315951648049, 1423478751372606738727083717622819759613728266146910029931391319788259321390),
]


def le32(v):
    return (v % 2**256).to_bytes(32, "little")


def le64(v):
    return (v % 2**512).to_bytes(64, "little")


class ScalarTests(unittest.TestCase):
    def test_constants(self):
        self.assertEqual(eddsa.SCALAR_LEN, 32)

    def test_reduce_hash_boundaries(self):
        for v in (0, L - 1, L, L + 1, 2**256 - 1, 1, 2**252, 123456789):
            out = eddsa.scalar_reduce_hash(le32(v))
            self.assertEqual(len(out), 32)
            self.assertEqual(int.from_bytes(out, "little"), v % L)

    def test_reduce_wide_boundaries(self):
        for v in (0, L - 1, L, L + 1, L << 256, 2**512 - 1, (L - 1) << 128):
            out = eddsa.scalar_reduce_wide(le64(v))
            self.assertEqual(len(out), 32)
            self.assertEqual(int.from_bytes(out, "little"), v % L)

    def test_mul32_mod_l(self):
        cases = [(0, L - 1), (L - 1, L - 1), (L + 1, L + 1),
                 (2**256 - 1, 3), (2**255, 2**255), (7, 11)]
        for a, b in cases:
            out = eddsa.sc_mul32(le32(a), le32(b))
            self.assertEqual(int.from_bytes(out, "little"), (a % L) * (b % L) % L)

    def test_add32_mod_l_overflow_carry(self):
        cases = [(0, L - 1), (L - 1, L - 1), (L - 1, 1),
                 (2**256 - 1, 2**256 - 1), (L, L)]
        for a, b in cases:
            out = eddsa.sc_add32(le32(a), le32(b))
            self.assertEqual(int.from_bytes(out, "little"), (a + b) % L)

    def test_is_canonical_boundaries(self):
        self.assertTrue(eddsa.sc_is_canonical(le32(0)))
        self.assertTrue(eddsa.sc_is_canonical(le32(L - 1)))
        self.assertTrue(eddsa.sc_is_canonical(le32(L - 2)))
        self.assertFalse(eddsa.sc_is_canonical(le32(L)))
        self.assertFalse(eddsa.sc_is_canonical(le32(L + 1)))
        self.assertFalse(eddsa.sc_is_canonical(le32(2**256 - 1)))

    def test_wrong_length(self):
        for bad in (bytes(31), bytes(33)):
            for fn in (eddsa.scalar_reduce_hash, eddsa.sc_is_canonical,
                       eddsa.ristretto255_base, eddsa.ristretto255_is_canonical):
                with self.assertRaises(ValueError):
                    fn(bad)
            with self.assertRaises(ValueError):
                eddsa.scalar_reduce_wide(bad + bytes(2))
            with self.assertRaises(ValueError):
                eddsa.sc_mul32(bad, bytes(32))
            with self.assertRaises(ValueError):
                eddsa.sc_add32(bytes(32), bad)
            with self.assertRaises(ValueError):
                eddsa.ristretto255_verify(bad, bytes(32), bytes(32), bytes(32))

    def test_wrong_type(self):
        for obj in ("x" * 32, 1234, None, [1] * 32):
            with self.assertRaises(TypeError):
                eddsa.scalar_reduce_hash(obj)
            with self.assertRaises(TypeError):
                eddsa.sc_is_canonical(obj)
            with self.assertRaises(TypeError):
                eddsa.ristretto255_base(obj)
            with self.assertRaises(TypeError):
                eddsa.ristretto255_is_canonical(obj)
            with self.assertRaises(TypeError):
                eddsa.ristretto255_verify(obj, bytes(32), bytes(32), bytes(32))


class RistrettoBaseTests(unittest.TestCase):
    def test_base_a1_multiples(self):
        # RFC 9496 A.1: encode(i*G) == B[i] for i = 0..15 (core gate)
        for i in range(16):
            enc = eddsa.ristretto255_base(le32(i))
            self.assertEqual(enc, bytes.fromhex(A1[i]), "B[%d]" % i)

    def test_base_identity(self):
        self.assertEqual(eddsa.ristretto255_base(le32(0)), bytes(32))

    def test_base_random(self):
        for k, expected in BASE_VECTORS:
            enc = eddsa.ristretto255_base(le32(k))
            self.assertEqual(enc, bytes.fromhex(expected))

    def test_is_canonical_a1_a2(self):
        for h in A1:
            self.assertTrue(eddsa.ristretto255_is_canonical(bytes.fromhex(h)))
        for h in A2:
            self.assertFalse(eddsa.ristretto255_is_canonical(bytes.fromhex(h)))
        self.assertTrue(eddsa.ristretto255_is_canonical(bytes(32)))  # identity


class RistrettoVerifyTests(unittest.TestCase):
    def test_valid_relations(self):
        for A, R, s, c in RELS:
            self.assertTrue(eddsa.ristretto255_verify(
                bytes.fromhex(A), bytes.fromhex(R),
                le32(s), le32(c)), "relation rejected")

    def test_prev_bypass_repro(self):
        # A single-bit mutation of the valid commitment must fail.
        A = eddsa.ristretto255_base(le32(3))
        R = eddsa.ristretto255_base(le32(5))
        s, c = le32(26), le32(7)
        self.assertTrue(eddsa.ristretto255_verify(A, R, s, c))
        Rm = bytearray(R)
        Rm[6] ^= 0x02
        self.assertFalse(eddsa.ristretto255_verify(A, bytes(Rm), s, c))

    def test_zero_cases(self):
        A = eddsa.ristretto255_base(le32(3))
        # s = 0: R must be -c*A
        c = 7
        R = eddsa.ristretto255_base(le32((-c * 3) % L))
        self.assertTrue(eddsa.ristretto255_verify(A, R, le32(0), le32(c)))
        # c = 0: R must be s*G
        s = 26
        R = eddsa.ristretto255_base(le32(s))
        self.assertTrue(eddsa.ristretto255_verify(A, R, le32(s), le32(0)))
        # s = c = 0: R must be identity
        self.assertTrue(eddsa.ristretto255_verify(A, bytes(32), le32(0), le32(0)))
        # wrong zero combos must fail (R = 26G here)
        self.assertFalse(eddsa.ristretto255_verify(A, R, le32(26), le32(c)))
        Rneg = eddsa.ristretto255_base(le32((-c * 3) % L))
        self.assertFalse(eddsa.ristretto255_verify(A, Rneg, le32(s), le32(0)))

    def test_identity_a_rejected(self):
        A = eddsa.ristretto255_base(le32(5))
        R = eddsa.ristretto255_base(le32(26))
        self.assertFalse(eddsa.ristretto255_verify(
            bytes(32), R, le32(26), le32(7)))

    def test_wrong_sign(self):
        A = eddsa.ristretto255_base(le32(3))
        s, c = 26, 7
        # s*G + c*A (wrong sign) instead of s*G - c*A
        Rplus = eddsa.ristretto255_base(le32((s + c * 3) % L))
        self.assertFalse(eddsa.ristretto255_verify(
            A, Rplus, le32(s), le32(c)))

    def test_tampered_r_s_c(self):
        A = eddsa.ristretto255_base(le32(3))
        R = eddsa.ristretto255_base(le32(5))
        s, c = le32(26), le32(7)
        self.assertTrue(eddsa.ristretto255_verify(A, R, s, c))
        Rt = bytearray(R); Rt[6] ^= 0x02
        self.assertFalse(eddsa.ristretto255_verify(A, bytes(Rt), s, c))
        self.assertFalse(eddsa.ristretto255_verify(
            A, R, le32(27), c))
        self.assertFalse(eddsa.ristretto255_verify(
            A, R, s, le32(8)))

    def test_noncanonical_scalars(self):
        A = eddsa.ristretto255_base(le32(3))
        R = eddsa.ristretto255_base(le32(5))
        self.assertFalse(eddsa.ristretto255_verify(
            A, R, le32(L), le32(7)))
        self.assertFalse(eddsa.ristretto255_verify(
            A, R, le32(26), le32(L + 1)))

    def test_noncanonical_points(self):
        A = eddsa.ristretto255_base(le32(3))
        R = eddsa.ristretto255_base(le32(5))
        # A with top byte set (0x80): a genuinely non-canonical encoding, so
        # verify must reject via canonicality.
        Abad = bytes([0x80]) + A[1:]
        self.assertFalse(eddsa.ristretto255_is_canonical(Abad))
        self.assertFalse(eddsa.ristretto255_verify(
            Abad, R, le32(26), le32(7)))
        # R with top byte set (0x80): empirically a *canonical* encoding of a
        # *different* point (not a canonicality rejection), so verify fails
        # via relation mismatch (wrong point).  Kept as the wrong-point check.
        Rbad = bytes([0x80]) + R[1:]
        self.assertTrue(eddsa.ristretto255_is_canonical(Rbad))
        self.assertFalse(eddsa.ristretto255_verify(
            A, Rbad, le32(26), le32(7)))
        # Truly non-canonical R from RFC 9496 A.2 (0x00 || 0xff*31):
        # is_canonical must be False and verify must reject.
        Rnoncan = bytes.fromhex(A2[0])
        self.assertFalse(eddsa.ristretto255_is_canonical(Rnoncan))
        self.assertFalse(eddsa.ristretto255_verify(
            A, Rnoncan, le32(26), le32(7)))

    def test_wrong_a(self):
        A2 = eddsa.ristretto255_base(le32(4))
        R = eddsa.ristretto255_base(le32(5))
        # 26*G - 7*(4G) = 0*G != 5G
        self.assertFalse(eddsa.ristretto255_verify(
            A2, R, le32(26), le32(7)))


if __name__ == "__main__":
    unittest.main()
