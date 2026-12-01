/*
 * Ristretto255 and scalar ABI tests for both shared and static builds.
 * Expected values come from RFC 9496 and an independent bigint reference.
 */

#include <stdio.h>
#include <string.h>
#include <stdbool.h>

#include "eddsa.h"

#include "scalar-vectors.h"
#include "schnorr-vectors.h"
#include "schnorr-mut-vectors.h"
#include "ristretto-rfc-vectors.h"

static int failed;

#define CHECK(cond, fmt, ...) do { \
	if (!(cond)) { \
		printf("FAIL: " fmt "\n", ##__VA_ARGS__); \
		failed++; \
	} \
} while (0)

static int
bytes_eq(const uint8_t *a, const uint8_t *b, size_t n)
{
	size_t i;
	int m = 0;

	for (i = 0; i < n; i++)
		m |= a[i] ^ b[i];
	return m == 0;
}

int
main(void)
{
	int i;

	/*
	 * 1. scalar_reduce_hash: 17 cases (0, L-1, L, L+1, max256,
	 *    12 random) — independent bigint mod L.
	 */
	for (i = 0; i < sv_hash_num; i++) {
		uint8_t out[32];

		scalar_reduce_hash(out, sv_hash[i].in);
		CHECK(bytes_eq(out, sv_hash[i].out, 32),
		      "reduce_hash[%d] mismatch", i);
	}

	/*
	 * 2. scalar_reduce_wide: 14 cases (0, L-1, L, L+1, L<<256,
	 *    max512, 8 random) — independent bigint mod L.
	 */
	for (i = 0; i < sv_wide_num; i++) {
		uint8_t out[32];

		scalar_reduce_wide(out, sv_wide[i].in);
		CHECK(bytes_eq(out, sv_wide[i].out, 32),
		      "reduce_wide[%d] mismatch", i);
	}

	/*
	 * 3. sc_mul32 / sc_add32: independent bigint mod L, incl.
	 *    overflow/carry inputs (2^256-1, L-1+L-1, ...).
	 */
	for (i = 0; i < sv_mul_num; i++) {
		uint8_t out[32];

		sc_mul32(out, sv_mul[i].a, sv_mul[i].b);
		CHECK(bytes_eq(out, sv_mul[i].out, 32),
		      "sc_mul32[%d] mismatch", i);
	}
	for (i = 0; i < sv_add_num; i++) {
		uint8_t out[32];

		sc_add32(out, sv_add[i].a, sv_add[i].b);
		CHECK(bytes_eq(out, sv_add[i].out, 32),
		      "sc_add32[%d] mismatch", i);
	}

	/*
	 * 4. sc_is_canonical: boundaries 0, L-1, L-2, L, L+1, max32.
	 */
	for (i = 0; i < sv_canon_num; i++)
		CHECK(sc_is_canonical(sv_canon[i].in) == (sv_canon[i].ok != 0),
		      "sc_is_canonical[%d] mismatch (expect %d)",
		      i, sv_canon[i].ok);

	/*
	 * 5. ristretto255_base: A.1 scalars 0..15 + 4 random, expected
	 *    encodings from the independent reference (core gate).
	 */
	for (i = 0; i < sv_base_num; i++) {
		uint8_t enc[32];

		ristretto255_base(enc, sv_base[i].scalar);
		CHECK(bytes_eq(enc, sv_base[i].enc, 32),
		      "ristretto255_base[%d] mismatch", i);
	}

	/*
	 * 6. ristretto255_is_canonical: RFC A.1 (16 valid), A.2
	 *    (29 invalid), identity, s = p, top-byte-0x80.
	 */
	for (i = 0; i < sv_cpoint_num; i++)
		CHECK(ristretto255_is_canonical(sv_cpoint[i].enc)
		      == (sv_cpoint[i].ok != 0),
		      "ristretto255_is_canonical[%d] mismatch (expect %d)",
		      i, sv_cpoint[i].ok);

	/*
	 * 7. RFC A.1 encode/decode round trip through the public API
	 *    (encode side uses the internal codec via the static
	 *    selftest only; here: decode + canonical re-encode gate).
	 */
	for (i = 0; i < 16; i++) {
		struct ed P;
		uint8_t enc[32];

		CHECK(ristretto255_decode(&P, rt_a1[i]) == 0,
		      "A.1 decode B[%d] rejected", i);
		ristretto255_encode(enc, &P);
		CHECK(bytes_eq(enc, rt_a1[i], 32),
		      "A.1 re-encode B[%d] mismatch", i);
	}

	/*
	 * 8. ristretto255_verify: 29 independent relations — 13 valid
	 *    (10 random, s=0, c=0, both-zero), 16 invalid (wrong sign,
	 *    tampered R/s/c, non-canonical s/c/A/R, identity A, wrong
	 *    A).
	 */
	for (i = 0; i < sv_rel_num; i++) {
		bool ok = ristretto255_verify(sv_rel[i].A, sv_rel[i].R,
					       sv_rel[i].s, sv_rel[i].c);

		CHECK(ok == (sv_rel[i].expect != 0),
		      "ristretto255_verify[%d] mismatch (expect %d)",
		      i, sv_rel[i].expect);
	}


	/*
	 * 9. FIX1 regression: controller's exact repro + systematic single-bit
	 *    mutations of the canonical R (byte-equality gate).
	 *    A = 3G, R = 5G, s = 26, c = 7 (26G - 7*3G = 5G).
	 */
	{
		uint8_t Rm[32];
		int canon_seen = 0;

		CHECK(ristretto255_verify(mut_A, mut_R, mut_s, mut_c) != 0,
		      "repro: valid relation rejected (%d)", 0);
		memcpy(Rm, mut_R, 32);
		Rm[6] ^= 0x02;
		CHECK(ristretto255_verify(mut_A, Rm, mut_s, mut_c) == 0,
		      "repro: R[6]^=0x02 accepted (P1) (%d)", 0);
		for (i = 0; i < 256; i++) {
			CHECK(ristretto255_verify(mut_A, mut_case[i].Rm,
						 mut_s, mut_c) == 0,
			      "mutation bit %d accepted", i);
			CHECK(ristretto255_is_canonical(mut_case[i].Rm)
			      == (mut_case[i].canon != 0),
			      "mutation bit %d canonicality mismatch", i);
			canon_seen += mut_case[i].canon;
		}
		CHECK(canon_seen == mut_case_canonical,
		      "canonical mutation count mismatch (%d)", 0);
	}

	if (failed) {
		printf("selftest-ristretto255: %d FAILURES\n", failed);
		return 1;
	}
	printf("selftest-ristretto255: all checks passed (%d hash, %d wide, "
	       "%d mul, %d add, %d scalar-canonical, %d base, "
	       "%d point-canonical, %d A.1 rt, %d relations, %d mutations)\n",
	       sv_hash_num, sv_wide_num, sv_mul_num, sv_add_num,
	       sv_canon_num, sv_base_num, sv_cpoint_num, 16,
	       sv_rel_num, 256);
	return 0;
}
