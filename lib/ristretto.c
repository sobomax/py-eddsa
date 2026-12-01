/*
 * Ristretto255 codec (RFC 9496, section 4).
 *
 * Canonical 32-byte little-endian encodings of elements of the
 * prime-order subgroup of Curve25519.  Internal representation is
 * the Edwards projective point (x, y, z, t); ristretto_decode()
 * always yields an affine point (z = 1) so the result can be used
 * directly as the public point of ed_dual_scale().
 *
 * A valid encoding (including the all-zero encoding of the identity
 * element) is NOT an acceptable authentication public key; that
 * rejection belongs to a later provisioning/verification layer.
 *
 * Constant-time notes: sqrt_ratio_m1() and encode() use constant-time
 * selection / absolute-value paths throughout.  decode() rejects
 * public input (non-canonical, negative s, ...) through ordinary
 * branches, which RFC 9496 permits for the decode function.
 *
 * The field routines in this library operate on non-negative limbs
 * only (two's-complement limbs must never reach fld_mul/fld_sq/
 * fld_pow2523), so every potentially negative intermediate is
 * normalised as "a - b + p in (0, 2p), then reduced".
 */

#include <stdint.h>
#include <string.h>

#include "fld.h"
#include "ed.h"
#include "eddsa.h"
#include "ristretto.h"

/*
 * p = 2^255 - 19 (little endian)
 */
static const uint8_t con_p_bytes[32] =
	{ 0xed, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
	  0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
	  0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
	  0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f };

/* RFC 9496 section 4.1 implementation constants (little endian) */
static const uint8_t con_sqrt_m1_bytes[32] =
	{ 0xb0, 0xa0, 0x0e, 0x4a, 0x27, 0x1b, 0xee, 0xc4,
	  0x78, 0xe4, 0x2f, 0xad, 0x06, 0x18, 0x43, 0x2f,
	  0xa7, 0xd7, 0xfb, 0x3d, 0x99, 0x00, 0x4d, 0x2b,
	  0x0b, 0xdf, 0xc1, 0x4f, 0x80, 0x24, 0x83, 0x2b };

static const uint8_t con_invsqrt_a_minus_d_bytes[32] =
	{ 0xea, 0x40, 0x5d, 0x80, 0xaa, 0xfd, 0xc8, 0x99,
	  0xbe, 0x72, 0x41, 0x5a, 0x17, 0x16, 0x2f, 0x9d,
	  0x40, 0xd8, 0x01, 0xfe, 0x91, 0x7b, 0xc2, 0x16,
	  0xa2, 0xfc, 0xaf, 0xcf, 0x05, 0x89, 0x6c, 0x78 };

/*
 * Constant-time helpers.  Boolean "masks" are -1 (true) or 0 (false)
 * so that they broadcast to limbs.
 */

/* -1 if a == b (both reduced), else 0. */
static int
ct_eq_fld(const fld_t a, const fld_t b)
{
	uint8_t ea[32], eb[32];
	int i, m = 0;

	fld_export(ea, a);
	fld_export(eb, b);
	for (i = 0; i < 32; i++)
		m |= ea[i] ^ eb[i];
	m |= m >> 16;
	m |= m >> 8;
	m |= m >> 4;
	m |= m >> 2;
	m |= m >> 1;
	return (m & 1) - 1;
}

/*
 * IS_NEGATIVE per RFC 9496 section 2.1: TRUE iff the least nonnegative
 * integer is ODD.  (Note: this is NOT the RFC 8032 point-compression
 * top-bit convention.)
 * Returns -1 if negative (odd), 0 otherwise.
 */
static int
ct_isneg_fld(const fld_t a)
{
	uint8_t e[32];

	fld_export(e, a);
	return -1 * (e[0] & 1);   /* -1 if odd (negative), 0 if even */
}

/* res = (mask ? a : b), constant time. */
static void
ct_select_fld(fld_t res, const fld_t a, const fld_t b, int mask)
{
	int i;

	for (i = 0; i < FLD_LIMB_NUM; i++)
		res[i] = (((limb_t)mask & a[i]) |
			 ((~(limb_t)mask) & b[i]));
}

/* res = |a| with a reduced, constant time, non-negative limbs. */
static void
ct_abs_fld(fld_t res, const fld_t a)
{
	fld_t p, n;

	fld_import(p, con_p_bytes);
	fld_sub(n, p, a);		/* p - a >= 0 */
	fld_reduce(n, n);
	ct_select_fld(res, n, a, ct_isneg_fld(a));
}

/*
 * SQRT_RATIO_M1(u, v) per RFC 9496 section 4.2.  Fully constant time;
 * the u == 0 and v == 0 special cases fall out of the generic
 * computation without branches.
 *
 * Returns 1 (was_square) or 0; *r receives the result (reduced).
 */
int
ristretto_sqrt_ratio_m1(fld_t r, const fld_t u, const fld_t v)
{
	fld_t m1, v2, v3, uv3, v4, uv7, pw, r0, r2, check, nu, num1,
	      r_prime;
	int correct, flipped, flipped_i, mask;

	fld_import(m1, con_sqrt_m1_bytes);

	fld_sq(v2, v);
	fld_mul(v3, v2, v);
	fld_mul(uv3, u, v3);
	fld_sq(v4, v2);
	fld_mul(uv7, uv3, v4);
	fld_pow2523(pw, uv7);		/* (u*v^7)^((p-5)/8) */
	fld_mul(r0, uv3, pw);		/* r */
	fld_sq(r2, r0);
	fld_mul(check, v, r2);

	fld_import(nu, con_p_bytes);
	fld_sub(nu, nu, u);
	fld_reduce(nu, nu);		/* -u */
	fld_mul(num1, nu, m1);		/* -u * SQRT_M1 */

	correct   = ct_eq_fld(check, u);
	flipped   = ct_eq_fld(check, nu);
	flipped_i = ct_eq_fld(check, num1);

	mask = -((flipped | flipped_i) & 1);
	fld_mul(r_prime, m1, r0);
	ct_select_fld(r, r_prime, r0, mask);
	ct_abs_fld(r, r);

	return (correct | flipped) & 1;
}

/*
 * Encode per RFC 9496 section 4.3.2.  P may be in any projective
 * coordinates; the output is the canonical 32-byte little-endian
 * encoding of the group element.
 */
void
ristretto_encode(uint8_t out[RISTRETTO_ENCODING_LEN], const struct ed *P)
{
	fld_t x0, y0, z0, t0;
	fld_t m1, amd, p, one;
	fld_t zpy, zmy, u1, u2, u2sq, denom, invsqrt, den1, den2,
	      z_inv, ix0, iy0, ench, tz, x, y, yn, xz, zmy2, den_inv, s;

	fld_import(m1, con_sqrt_m1_bytes);
	fld_import(amd, con_invsqrt_a_minus_d_bytes);
	fld_import(p, con_p_bytes);
	fld_set0(one, 1);

	memcpy(x0, P->x, sizeof(fld_t));
	memcpy(y0, P->y, sizeof(fld_t));
	memcpy(z0, P->z, sizeof(fld_t));
	memcpy(t0, P->t, sizeof(fld_t));

	/* u1 = (z0 + y0) * (z0 - y0) */
	fld_add(zpy, z0, y0);
	fld_reduce(zpy, zpy);
	fld_sub(zmy, z0, y0);
	fld_add(zmy, zmy, p);		/* (z0 - y0) + p in (0, 2p) */
	fld_reduce(zmy, zmy);
	fld_mul(u1, zpy, zmy);

	/* u2 = x0 * y0; denom = u1 * u2^2 */
	fld_mul(u2, x0, y0);
	fld_sq(u2sq, u2);
	fld_mul(denom, u1, u2sq);

	/* (_, invsqrt) = SQRT_RATIO_M1(1, u1 * u2^2) */
	(void)ristretto_sqrt_ratio_m1(invsqrt, one, denom);

	fld_mul(den1, invsqrt, u1);
	fld_mul(den2, invsqrt, u2);
	fld_mul(z_inv, den1, den2);
	fld_mul(z_inv, z_inv, t0);

	fld_mul(ix0, x0, m1);
	fld_mul(iy0, y0, m1);
	fld_mul(ench, den1, amd);

	/* rotate = IS_NEGATIVE(t0 * z_inv) */
	fld_mul(tz, t0, z_inv);
	ct_select_fld(x, iy0, x0, ct_isneg_fld(tz));
	ct_select_fld(y, ix0, y0, ct_isneg_fld(tz));
	ct_select_fld(den_inv, ench, den2, ct_isneg_fld(tz));

	/* y = CT_SELECT(-y IF IS_NEGATIVE(x * z_inv) ELSE y) */
	fld_sub(yn, p, y);
	fld_reduce(yn, yn);
	fld_mul(xz, x, z_inv);
	ct_select_fld(y, yn, y, ct_isneg_fld(xz));

	/* s = CT_ABS(den_inv * (z - y)) */
	fld_sub(zmy2, z0, y);
	fld_add(zmy2, zmy2, p);
	fld_reduce(zmy2, zmy2);
	fld_mul(s, den_inv, zmy2);
	ct_abs_fld(s, s);

	fld_export(out, s);
}

/*
 * Decode per RFC 9496 section 4.3.1.  On success P holds the group
 * element in affine form (z = 1, t = x*y).
 *
 * Returns 0 on success, -1 if the encoding is rejected (non-canonical
 * s >= p, negative s, u/v nonsquare with v zero and u nonzero,
 * negative t, or y == 0).
 */
int
ristretto_decode(struct ed *P, const uint8_t in[RISTRETTO_ENCODING_LEN])
{
	fld_t s, ss, one, p, u1, u2, u2sq, u1sq, du1sq, v, vden, invsqrt,
	      den_x, den_y, xs, x, y, t, zero;
	uint8_t canon[32];
	int i, was_square;

	fld_import(s, in);
	fld_export(canon, s);
	for (i = 0; i < 32; i++)
		if (canon[i] != in[i])
			return -1;		/* s >= p: non-canonical */
	if (in[0] & 1)
		return -1;		/* IS_NEGATIVE(s): s is odd (RFC 9496 2.1) */

	fld_set0(one, 1);
	fld_import(p, con_p_bytes);

	fld_sq(ss, s);
	fld_sub(u1, one, ss);
	fld_add(u1, u1, p);		/* u1 = 1 - ss, normalised */
	fld_reduce(u1, u1);
	fld_add(u2, one, ss);		/* u2 = 1 + ss in (1, 2p) */
	fld_reduce(u2, u2);
	fld_sq(u2sq, u2);
	fld_sq(u1sq, u1);
	fld_mul(du1sq, con_d, u1sq);
	fld_sub(v, p, du1sq);
	fld_reduce(v, v);		/* v = -D * u1^2 */
	fld_sub(v, v, u2sq);
	fld_add(v, v, p);
	fld_reduce(v, v);		/* v = -(D * u1^2) - u2^2 */

	fld_mul(vden, v, u2sq);
	was_square = ristretto_sqrt_ratio_m1(invsqrt, one, vden);

	fld_mul(den_x, invsqrt, u2);
	/* den_y = invsqrt * den_x * v (RFC 9496 4.3.1, verbatim) */
	fld_mul(den_y, invsqrt, den_x);
	fld_mul(den_y, den_y, v);
	fld_scale2(xs, s);		/* 2*s in [0, 2^255), non-negative */
	fld_mul(x, xs, den_x);
	ct_abs_fld(x, x);
	fld_mul(y, u1, den_y);
	fld_mul(t, x, y);

	if (!was_square)
		return -1;
	if (ct_isneg_fld(t) == -1)
		return -1;
	for (i = 0; i < FLD_LIMB_NUM; i++)
		zero[i] = 0;
	if (fld_eq(y, zero))
		return -1;

	memcpy(P->x, x, sizeof(fld_t));
	memcpy(P->y, y, sizeof(fld_t));
	memcpy(P->t, t, sizeof(fld_t));
	fld_set0(P->z, 1);
	return 0;
}
