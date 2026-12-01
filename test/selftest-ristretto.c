/*
 * selftest-ristretto.c — Ristretto255 codec (RFC 9496, section 4).
 *
 * Test-only.  Links against the static library (uses non-exported
 * library internals: struct ed, ed_dual_scale, ed_zero, field ops).
 *
 * Gates (vectors generated from the primary RFC 9496 text, see
 * evidence/gen_rfc_c_arrays.py and evidence/ref_ristretto.py):
 *   1. A.1: encode(i*G) == B[i] for i = 0..15 (encode side).
 *   2. A.1: decode(B[i]) succeeds, yields affine form (z = 1, t = x*y),
 *      is on the curve (-x^2 + y^2 = 1 + d x^2 y^2), and re-encodes
 *      to exactly B[i] (decode side / canonical round-trip).
 *      NOTE: decode(B[i]) is NOT compared against fixed Edwards
 *      coordinates; group equality for ristretto is quotient-based
 *      (RFC 9496 4.3.3), so coordinate equality is not a valid gate.
 *   3. The 121 generated reference cases (test/ristretto-vectors.h):
 *      every invalid encoding (all 29 RFC A.2 vectors, non-canonical
 *      s >= p, s >= 2^255, negative s, nonsquare, negative t, y = 0)
 *      is rejected; every valid one decodes and re-encodes exactly.
 *   4. A.4: all 6 SQRT_RATIO_M1 vectors (4 was_square=TRUE,
 *      2 was_square=FALSE) match (was_square, r).
 *
 * A valid encoding (including the all-zero identity) is NOT an
 * acceptable authentication public key; that rejection belongs to a
 * later provisioning/verification layer (out of scope here).
 */

#include <stdio.h>
#include <string.h>

#include "ed.h"
#include "sc.h"
#include "ristretto.h"
#include "ristretto-vectors.h"
#include "ristretto-rfc-vectors.h"

extern const struct ed ed_zero;

static int fails = 0;

#define CHECK(cond, ...) do { \
	if (!(cond)) { \
		fails++; \
		printf("FAIL: " __VA_ARGS__); \
		printf("\n"); \
	} \
} while (0)

static int
bytes_eq(const uint8_t *a, const uint8_t *b, size_t n)
{
	size_t i;
	int d = 0;

	for (i = 0; i < n; i++)
		d |= a[i] ^ b[i];
	return d == 0;
}

static void
scalar_from_u32(sc_t s, unsigned v)
{
	uint8_t b[32];
	int i;

	memset(b, 0, sizeof(b));
	for (i = 0; i < 4; i++)
		b[i] = (uint8_t)(v >> (8 * i));
	sc_import(s, b, sizeof(b));
}

/*
 * Affine on-curve check for the Edwards curve -x^2 + y^2 = 1 + d x^2 y^2,
 * with the library's non-negative-limb normalisation
 * ("a - b + p in (0, 2p), then reduced").
 */
static int
affine_on_curve(const struct ed *P)
{
	fld_t one, p, x2, y2, lhs, rhs, tmp;
	static const uint8_t pbytes[32] =
		{ 0xed, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
		  0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
		  0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
		  0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f };

	fld_set0(one, 1);
	fld_import(p, pbytes);
	fld_sq(x2, P->x);
	fld_sq(y2, P->y);
	fld_sub(lhs, y2, x2);
	fld_add(lhs, lhs, p);
	fld_reduce(lhs, lhs);		/* lhs = -x^2 + y^2 */
	fld_mul(tmp, x2, y2);
	fld_mul(rhs, con_d, tmp);
	fld_add(rhs, rhs, one);
	fld_reduce(rhs, rhs);		/* rhs = 1 + d x^2 y^2 */
	return fld_eq(lhs, rhs) == 1;
}

int
main(void)
{
	int i;

	/*
	 * 1. A.1 encode side: encode(i * G) must equal the RFC B[i] table,
	 * where G = 1*basepoint.  i*G is produced by the library's
	 * ed_dual_scale(R, 0, i, G) = 0*basepoint + i*G.
	 */
	{
		struct ed Bp, R;
		fld_t zinv, tx, ty, tt;
		sc_t s0, si;

		scalar_from_u32(s0, 0);
		scalar_from_u32(si, 1);
		ed_scale_base(&Bp, si);		/* Bp = base point, projective */
		/*
		 * ed_dual_scale() requires Q affine (z = 1); affine-ize.
		 */
		fld_inv(zinv, Bp.z);
		fld_mul(tx, Bp.x, zinv);
		fld_mul(ty, Bp.y, zinv);
		fld_mul(tt, Bp.t, zinv);
		memcpy(Bp.x, tx, sizeof(fld_t));
		memcpy(Bp.y, ty, sizeof(fld_t));
		memcpy(Bp.t, tt, sizeof(fld_t));
		fld_set0(Bp.z, 1);
		CHECK(affine_on_curve(&Bp), "base point not on curve");

		for (i = 0; i < 16; i++) {
			uint8_t enc[32];

			scalar_from_u32(si, (unsigned)i);
			ed_dual_scale(&R, s0, si, &Bp);	/* R = i*Bp */
			ristretto_encode(enc, &R);
			CHECK(bytes_eq(enc, rt_a1[i], 32),
			      "A.1 encode: B[%d] mismatch", i);
		}
	}

	/*
	 * 2. A.1 decode side: decode(B[i]) -> affine (z=1, t=x*y), on
	 * curve, exact canonical re-encode.
	 */
	for (i = 0; i < 16; i++) {
		struct ed P;
		fld_t one, txy;
		uint8_t enc[32];

		CHECK(ristretto_decode(&P, rt_a1[i]) == 0,
		      "A.1 decode: B[%d] rejected", i);
		fld_set0(one, 1);
		CHECK(fld_eq(P.z, one) == 1,
		      "A.1 decode: B[%d] z != 1 (not affine)", i);
		fld_mul(txy, P.x, P.y);
		CHECK(fld_eq(P.t, txy) == 1,
		      "A.1 decode: B[%d] t != x*y", i);
		CHECK(affine_on_curve(&P),
		      "A.1 decode: B[%d] not on curve", i);
		ristretto_encode(enc, &P);
		CHECK(bytes_eq(enc, rt_a1[i], 32),
		      "A.1 decode: B[%d] re-encode mismatch", i);
	}

	/*
	 * 3. Generated reference cases (121): exact accept/reject and
	 * canonical re-encode.  Includes all 29 RFC A.2 invalids,
	 * non-canonical s >= p and s >= 2^255, negative s, and 64
	 * random encodings.
	 */
	for (i = 0; i < rt_vecs_num; i++) {
		struct ed P;
		uint8_t enc[32];
		int rc = ristretto_decode(&P, rt_vecs[i].in);

		if (rt_vecs[i].valid) {
			CHECK(rc == 0, "gen case %d: expected valid", i);
			if (rc == 0) {
				ristretto_encode(enc, &P);
				CHECK(bytes_eq(enc, rt_vecs[i].reenc, 32),
				      "gen case %d: re-encode mismatch", i);
			}
		} else {
			CHECK(rc == -1, "gen case %d: expected reject", i);
		}
	}

	/*
	 * 4. A.4: SQRT_RATIO_M1 vectors (both was_square polarities).
	 */
	for (i = 0; i < 6; i++) {
		fld_t u, v, r;
		uint8_t rb[32];
		int ws;

		fld_import(u, rt_a4[i].u);
		fld_import(v, rt_a4[i].v);
		ws = ristretto_sqrt_ratio_m1(r, u, v);
		fld_export(rb, r);
		CHECK(ws == rt_a4[i].was_square,
		      "A.4 %d: was_square %d != %d", i,
		      ws, rt_a4[i].was_square);
		CHECK(bytes_eq(rb, rt_a4[i].r, 32),
		      "A.4 %d: r mismatch", i);
	}

	if (fails) {
		printf("selftest-ristretto: %d FAILURES\n", fails);
		return 1;
	}
	printf("selftest-ristretto: all checks passed "
	       "(A.1 16x2, %d reference cases, A.4 6)\n", rt_vecs_num);
	return 0;
}
