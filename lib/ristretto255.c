/*
 * Ristretto255 (RFC 9496) and scalar public protocol-agnostic C wrappers.
 *
 * Built on the internal Ristretto codec (lib/ristretto.c) and the existing
 * scalar ring Z/LZ (lib/sc.c).  No new scalar arithmetic is introduced:
 * the helpers are thin, constant-time wrappers around sc_import /
 * sc_reduce / sc_mul / sc_add + sc_export.
 *
 * Conventions:
 *  - All scalar I/O is little-endian: 32 bytes (64 bytes for wide
 *    reduction).  Scalars are reduced modulo
 *    L = 2^252 + 27742317777372353535851937790883648493.
 *  - NO Ed25519 clamping: inputs are taken as-is and reduced mod L;
 *    canonical inputs (value < L) round-trip unchanged.
 *  - Ristretto group equality is determined by canonical encoding
 *    comparison (RFC 9496 quotient representation); Edwards coordinate
 *    equality is never used.
 *  - A valid Ristretto encoding (including the all-zero identity) is NOT
 *    an acceptable authentication public key.  ristretto255_verify()
 *    rejects identity A as local security policy;
 *    ristretto255_is_canonical() is pure math and accepts it.
 *  - Private scalars and fresh random nonce scalars must be nonzero;
 *    retry-on-zero generation belongs to the caller (provisioning layer).
 *
 * Constant-time notes (source level; no formal audit claimed):
 *  - scalar helpers use the library's Barrett reduction (constant time
 *    in the value) and branchless byte-comparison predicates.
 *  - ristretto255_base() uses the constant-time ed_scale_base() and the
 *    constant-time codec encode path.
 *  - ristretto255_verify() uses ed_dual_scale() (documented vartime for
 *    public inputs) and a constant-time comparison of the encoded
 *    result against R.
 *  - Private scalars are kept in sc_t locals and the nested codec locals
 *    live below them; each secret-touching wrapper finishes with
 *    burnstack(2048) (USE_STACKCLEAN convention, as in x25519.c).
 */

#include <stdint.h>
#include <string.h>

#include "eddsa.h"
#include "sc.h"
#include "ed.h"
#include "fld.h"
#include "ristretto.h"
#include "burnstack.h"

/*
 * p = 2^255 - 19 (little endian)
 */
static const uint8_t con_p_bytes[32] =
	{ 0xed, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
	  0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
	  0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
	  0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f };

/*
 * scalar_reduce_wide - reduce a 512bit little-endian integer modulo L.
 */
void
scalar_reduce_wide(uint8_t out[SCALAR_LEN], const uint8_t in[64])
{
	sc_t s;

	sc_import(s, in, 64);		/* Barrett-reduced mod L */
	sc_export(out, s);
	burnstack(2048);
}

/*
 * scalar_reduce_hash - reduce a 256bit little-endian hash modulo L.
 */
void
scalar_reduce_hash(uint8_t out[SCALAR_LEN], const uint8_t in[32])
{
	sc_t s;

	sc_import(s, in, 32);		/* Barrett-reduced mod L */
	sc_export(out, s);
	burnstack(2048);
}

/*
 * sc_mul32 - out = a * b mod L (both 32-byte little endian).
 */
void
sc_mul32(uint8_t out[SCALAR_LEN], const uint8_t a[32], const uint8_t b[32])
{
	sc_t x, y;

	sc_import(x, a, 32);
	sc_import(y, b, 32);
	sc_mul(x, x, y);		/* reduced mod L */
	sc_export(out, x);
	burnstack(2048);
}

/*
 * sc_add32 - out = a + b mod L.  sc_add() only adds limbs, so the
 * result MUST be reduced before export (plan MUST).
 */
void
sc_add32(uint8_t out[SCALAR_LEN], const uint8_t a[32], const uint8_t b[32])
{
	sc_t x, y;

	sc_import(x, a, 32);
	sc_import(y, b, 32);
	sc_add(x, x, y);
	sc_reduce(x, x);
	sc_export(out, x);
	burnstack(2048);
}

/*
 * sc_is_canonical - TRUE iff in is the canonical little-endian encoding
 * of a scalar < L (i.e. import/reduce/export round-trips unchanged).
 */
int
sc_is_canonical(const uint8_t in[32])
{
	sc_t s;
	uint8_t out[32];
	int i, m = 0;

	sc_import(s, in, 32);
	sc_export(out, s);
	for (i = 0; i < 32; i++)
		m |= out[i] ^ in[i];
	burnstack(2048);
	return m == 0;
}

/*
 * ristretto255_encode - canonical RFC 9496 4.3.2 encoding of a group
 * element (any projective coordinates).
 */
void
ristretto255_encode(uint8_t out[32], const struct ed *P)
{
	ristretto_encode(out, P);
}

/*
 * ristretto255_decode - RFC 9496 4.3.1 decode.  On success P holds the
 * affine (z = 1) group element.  Returns 0 on success, -1 if rejected
 * (non-canonical s >= p, negative s, non-square, negative t, y = 0).
 */
int
ristretto255_decode(struct ed *P, const uint8_t in[32])
{
	return ristretto_decode(P, in);
}

/*
 * ristretto255_base - out = encode(scalar * G), scalar 32-byte LE
 * (reduced mod L by the constant-time base multiplication).
 */
void
ristretto255_base(uint8_t out[32], const uint8_t scalar[32])
{
	struct ed P;
	sc_t s;

	sc_import(s, scalar, 32);
	ed_scale_base(&P, s);
	ristretto_encode(out, &P);
	burnstack(2048);
}

/*
 * ristretto255_is_canonical - pure-math predicate: TRUE iff in is a
 * valid (canonical) Ristretto encoding, including the all-zero identity.
 */
int
ristretto255_is_canonical(const uint8_t in[32])
{
	struct ed P;

	return ristretto_decode(&P, in) == 0;
}

/*
 * ristretto255_verify - Schnorr-style relation check: s*G - c*A == R.
 *
 * A, R: canonical Ristretto encodings (32 bytes LE); s, c: 32-byte LE
 * scalars, required canonical (< L), no clamping; zero s and/or c are
 * mathematically valid and accepted here (provisioning nonzero policy
 * belongs to the caller).
 *
 * Rejects: non-canonical s or c, non-canonical A or R, and identity A
 * (identity is a valid group encoding but not an acceptable
 * authentication key).  Group equality is checked by canonical
 * encoding comparison, never by Edwards coordinates.
 *
 * Returns true iff the relation holds.
 */
bool
ristretto255_verify(const uint8_t A[32], const uint8_t R[32],
		    const uint8_t s[32], const uint8_t c[32])
{
	struct ed Ap, Am, X;
	fld_t p, zero, one, nx, nt;
	sc_t ss, cc;
	uint8_t enc[32];
	int i, m = 0;

	/* canonical scalars (no clamping) */
	if (!sc_is_canonical(s) || !sc_is_canonical(c))
		return false;

	/* canonical point decodes (decode is the validity check) */
	if (ristretto_decode(&Ap, A) != 0)
		return false;
	if (ristretto_decode(&X, R) != 0)
		return false;

	/* identity A is not an acceptable authentication key */
	fld_set0(zero, 0);
	fld_set0(one, 1);
	if (fld_eq(Ap.x, zero) && fld_eq(Ap.y, one))
		return false;

	/* Am = -A: negate x and t (y, z unchanged; affine stays affine) */
	fld_import(p, con_p_bytes);
	fld_sub(nx, p, Ap.x);		/* p - x in [0, p], 0 -> p */
	fld_reduce(nx, nx);
	fld_sub(nt, p, Ap.t);
	fld_reduce(nt, nt);
	memcpy(Am.x, nx, sizeof(fld_t));
	memcpy(Am.y, Ap.y, sizeof(fld_t));
	memcpy(Am.z, Ap.z, sizeof(fld_t));
	memcpy(Am.t, nt, sizeof(fld_t));

	/* X = s*G + c*(-A) = s*G - c*A  (ed_dual_scale: x*base + y*Q,
	 * Q affine; sign is essential: s*G - c*A == R) */
	sc_import(ss, s, 32);
	sc_import(cc, c, 32);
	ed_dual_scale(&X, ss, cc, &Am);
	ristretto_encode(enc, &X);

	/* full byte-equality of the encoded result against R (constant-time) */
	for (i = 0; i < 32; i++)
		m |= enc[i] ^ R[i];

	burnstack(2048);
	return m == 0;
}
