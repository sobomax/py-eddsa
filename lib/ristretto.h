/*
 * Ristretto255 codec (RFC 9496, section 4).
 *
 * See ristretto.c for the constant-time and representation notes.
 * Note: a valid encoding (including the all-zero identity encoding)
 * is not an acceptable authentication public key; that check belongs
 * to a later provisioning/verification layer.
 */

#ifndef RISTRETTO_H
#define RISTRETTO_H

#include <stdint.h>

#include "ed.h"
#include "eddsa.h"

#define RISTRETTO_ENCODING_LEN	32

/*
 * SQRT_RATIO_M1(u, v) per RFC 9496 section 4.2.  Constant time.
 * Returns 1 (was_square) or 0; r receives the (reduced) result.
 */
EDDSA_DECL int	ristretto_sqrt_ratio_m1(fld_t r,
					const fld_t u,
					const fld_t v);

/*
 * Encode a group element (any projective coordinates) into the
 * canonical 32-byte little-endian encoding (RFC 9496 section 4.3.2).
 */
EDDSA_DECL void	ristretto_encode(uint8_t out[RISTRETTO_ENCODING_LEN],
					const struct ed *P);

/*
 * Decode a 32-byte little-endian encoding into the group element P
 * in affine form (z = 1, RFC 9496 section 4.3.1).
 * Returns 0 on success, -1 if the encoding is rejected.
 */
EDDSA_DECL int	ristretto_decode(struct ed *P,
				 const uint8_t in[RISTRETTO_ENCODING_LEN]);

#endif
