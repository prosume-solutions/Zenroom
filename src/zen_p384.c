/* This file is part of Zenroom (https://zenroom.dyne.org)
 *
 * Copyright (C) 2026 Dyne.org foundation
 * ES384 (ECDSA over NIST P-384 with SHA-384), contributed by PROSUME
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU Affero General Public License as
 * published by the Free Software Foundation, either version 3 of the
 * License, or (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU Affero General Public License for more details.
 *
 * You should have received a copy of the GNU Affero General Public License
 * along with this program.  If not, see <https://www.gnu.org/licenses/>.
 *
 */

/*** ES384: ECDSA over the NIST P-384 curve with SHA-384 (RFC 7518 §3.4).

	Keys and signatures use the same raw shapes as the es256 module:

	- secret key: 48-byte big-endian scalar, 0 < sk < n
	- public key: 96 bytes X‖Y without the 0x04 prefix; the 97-byte SEC1
	  uncompressed form (0x04‖X‖Y) and the 49-byte compressed form
	  (0x02/0x03‖X) are accepted as input
	- signature: 96 bytes r‖s, fixed width, big-endian

	Signing is deterministic (RFC 6979 with HMAC-SHA-384) unless an
	ephemeral key k is given. Verification accepts high and low S.

	The arithmetic is Milagro's NIST384 curve (lib/milagro-crypto-c).

	@module ES384
	@author PROSUME, for Dyne.org
	@copyright Dyne.org foundation 2026
*/

#include <string.h>
#include <amcl.h>
#include <ecdh_NIST384.h>

#include <zen_error.h>
#include <zen_octet.h>
#include <zenroom.h>
#include <lua_functions.h>

#define P384_SK_SIZE 48
#define P384_PK_SIZE 96               /* X‖Y */
#define P384_UNCOMPRESSED_PK_SIZE 97  /* 0x04‖X‖Y */
#define P384_COMPRESSED_PK_SIZE 49    /* 0x02/0x03‖X */
#define P384_SIG_SIZE 96              /* r‖s */
#define P384_OKM_SIZE 64              /* HKDF output for scalar derivation */
#define P384_SHA 48                   /* SHA-384 */

/* Fill a 97-byte SEC1 uncompressed point from any accepted public key
 * encoding. Returns NULL on success, an error message otherwise. The
 * point is also checked to be on the curve and not the identity. */
static const char *p384_load_public_key(const octet *pk, octet *W) {
	ECP_NIST384 P;
	char cbuf[P384_COMPRESSED_PK_SIZE];
	octet C = {.len = 0, .max = sizeof(cbuf), .val = cbuf};
	if(pk->len == P384_PK_SIZE) {
		W->val[0] = 0x04;
		memcpy(W->val + 1, pk->val, P384_PK_SIZE);
		W->len = P384_UNCOMPRESSED_PK_SIZE;
	} else if(pk->len == P384_UNCOMPRESSED_PK_SIZE) {
		if(pk->val[0] != 0x04) return "Invalid uncompressed ES384 public key prefix: 0x04 expected";
		memcpy(W->val, pk->val, P384_UNCOMPRESSED_PK_SIZE);
		W->len = P384_UNCOMPRESSED_PK_SIZE;
	} else if(pk->len == P384_COMPRESSED_PK_SIZE) {
		if(pk->val[0] != 0x02 && pk->val[0] != 0x03)
			return "Invalid compressed ES384 public key prefix: 0x02 or 0x03 expected";
		memcpy(C.val, pk->val, P384_COMPRESSED_PK_SIZE);
		C.len = P384_COMPRESSED_PK_SIZE;
		if(!ECP_NIST384_fromOctet(&P, &C)) return "Invalid ES384 public key: not a point on P-384";
		ECP_NIST384_toOctet(W, &P, false);
		return NULL;
	} else {
		return "Invalid ES384 public key length: 96, 97 or 49 bytes expected";
	}
	if(!ECP_NIST384_fromOctet(&P, W)) return "Invalid ES384 public key: not a point on P-384";
	if(ECP_NIST384_isinf(&P)) return "Invalid ES384 public key: point at infinity";
	return NULL;
}

/* 1 if 0 < sk < n */
static int p384_valid_secret(const octet *sk) {
	BIG_384_29 s, n;
	if(sk->len != P384_SK_SIZE) return 0;
	BIG_384_29_fromBytesLen(s, sk->val, P384_SK_SIZE);
	BIG_384_29_rcopy(n, CURVE_Order_NIST384);
	return !BIG_384_29_iszilch(s) && BIG_384_29_comp(s, n) < 0;
}

/* Reduce 64 bytes of key material to a secret scalar in [1, n-1]:
   d = (okm mod (n-1)) + 1, the extra-random-bits method of FIPS 186-5
   A.2.1. Used by keygen (okm from Zenroom's RNG) and by derive_secret
   (okm from HKDF, Two Locks Core Spec section 8). */
static void p384_reduce_okm(char *sk, const char *okm) {
	DBIG_384_29 dd;
	BIG_384_29 n1, d;
	BIG_384_29_dfromBytesLen(dd, (char*)okm, P384_OKM_SIZE);
	BIG_384_29_rcopy(n1, CURVE_Order_NIST384);
	BIG_384_29_dec(n1, 1);
	BIG_384_29_norm(n1);
	BIG_384_29_dmod(d, dd, n1);
	BIG_384_29_inc(d, 1);
	BIG_384_29_norm(d);
	BIG_384_29_toBytes(sk, d);
	BIG_384_29_zero(d);
	BIG_384_29_dzero(dd);
}

/*** Generate a random ES384 secret key from Zenroom's random generator.

	@function ES384.keygen
	@return a 48-byte secret key
	@usage
	ES384 = require('es384')
	sk = ES384.keygen()
 */
static int p384_keygen(lua_State *L) {
	BEGIN();
	zenroom_t *Z = zen_get_context(L);
	char okm[P384_OKM_SIZE];
	octet *sk = o_new(L, P384_SK_SIZE); SAFE(sk, "Could not create ES384 secret key");
	if(zen_rng_fill(Z, okm, sizeof(okm)) != 0) {
		memset(okm, 0, sizeof(okm));
		THROW("Random generator unavailable");
		END(1);
	}
	p384_reduce_okm(sk->val, okm);
	sk->len = P384_SK_SIZE;
	memset(okm, 0, sizeof(okm));
	END(1);
}

/*** Compute the ES384 public key of a secret key.

	@function ES384.pubgen
	@param sk the 48-byte secret key
	@return the 96-byte public key X‖Y
 */
static int p384_pubgen(lua_State *L) {
	BEGIN();
	char *failed_msg = NULL;
	const octet *sk = NULL;
	octet *pk = NULL;
	char sbuf[P384_SK_SIZE];
	octet S = {.len = 0, .max = sizeof(sbuf), .val = sbuf};
	char wbuf[P384_UNCOMPRESSED_PK_SIZE];
	octet W = {.len = 0, .max = sizeof(wbuf), .val = wbuf};
	sk = o_arg(L, 1); SAFE_GOTO(sk, "Could not allocate ES384 secret key");
	SAFE_GOTO(p384_valid_secret(sk), "Invalid ES384 secret key: 48 bytes, 0 < sk < n expected");
	OCT_copy(&S, (octet*)sk);
	ECP_NIST384_KEY_PAIR_GENERATE(NULL, &S, &W);
	pk = o_new(L, P384_PK_SIZE); SAFE_GOTO(pk, "Could not create ES384 public key");
	memcpy(pk->val, W.val + 1, P384_PK_SIZE);
	pk->len = P384_PK_SIZE;
end:
	OCT_clear(&S);
	o_free(L, sk);
	if(failed_msg) {
		THROW(failed_msg);
	}
	END(1);
}

/*** Check that a public key is a valid P-384 point (96, 97 or 49 bytes).

	@function ES384.pubcheck
	@param pk the public key
	@return true if valid, false otherwise
 */
static int p384_pubcheck(lua_State *L) {
	BEGIN();
	char *failed_msg = NULL;
	const octet *pk = o_arg(L, 1); SAFE_GOTO(pk, "Could not allocate ES384 public key");
	char wbuf[P384_UNCOMPRESSED_PK_SIZE];
	octet W = {.len = 0, .max = sizeof(wbuf), .val = wbuf};
	const char *err = p384_load_public_key(pk, &W);
	lua_pushboolean(L, err == NULL && ECP_NIST384_PUBLIC_KEY_VALIDATE(&W) == 0);
end:
	o_free(L, pk);
	if(failed_msg) {
		THROW(failed_msg);
	}
	END(1);
}

/*** Sign a message with ES384: SHA-384 of the exact bytes, ECDSA over P-384.

	Deterministic (RFC 6979) when no ephemeral key is given.

	@function ES384.sign
	@param sk the 48-byte secret key
	@param m the message
	@param k optional 48-byte ephemeral key (for test vectors only)
	@return the 96-byte signature r‖s
 */
static int p384_sign(lua_State *L) {
	BEGIN();
	char *failed_msg = NULL;
	int n_args = lua_gettop(L);
	const octet *sk = NULL, *m = NULL, *k = NULL;
	octet *sig = NULL;
	char cbuf[P384_SK_SIZE], dbuf[P384_SK_SIZE];
	octet C = {.len = 0, .max = sizeof(cbuf), .val = cbuf};
	octet D = {.len = 0, .max = sizeof(dbuf), .val = dbuf};
	int res;
	sk = o_arg(L, 1); SAFE_GOTO(sk, "Could not allocate ES384 secret key");
	SAFE_GOTO(p384_valid_secret(sk), "Invalid ES384 secret key: 48 bytes, 0 < sk < n expected");
	m = o_arg(L, 2); SAFE_GOTO(m, "Could not allocate message");
	if(n_args > 2) {
		k = o_arg(L, 3); SAFE_GOTO(k, "Could not allocate ephemeral key");
		SAFE_GOTO(p384_valid_secret(k), "Invalid ES384 ephemeral key: 48 bytes, 0 < k < n expected");
		res = ECP_NIST384_SP_DSA(P384_SHA, NULL, (octet*)k, (octet*)sk, (octet*)m, &C, &D);
	} else {
		res = ECP_NIST384_SP_DSA_DET(P384_SHA, (octet*)sk, (octet*)m, &C, &D, NULL);
	}
	SAFE_GOTO(res == 0, "Could not sign message with ES384");
	SAFE_GOTO(C.len == P384_SK_SIZE && D.len == P384_SK_SIZE, "Unexpected ES384 signature size");
	sig = o_new(L, P384_SIG_SIZE); SAFE_GOTO(sig, "Could not create ES384 signature");
	memcpy(sig->val, C.val, P384_SK_SIZE);
	memcpy(sig->val + P384_SK_SIZE, D.val, P384_SK_SIZE);
	sig->len = P384_SIG_SIZE;
end:
	o_free(L, k);
	o_free(L, m);
	o_free(L, sk);
	if(failed_msg) {
		THROW(failed_msg);
	}
	END(1);
}

/*** Verify an ES384 signature over the exact bytes of a message.

	@function ES384.verify
	@param pk the public key (96, 97 or 49 bytes)
	@param m the message
	@param sig the 96-byte signature r‖s
	@return true if the signature verifies, false otherwise
 */
static int p384_verify(lua_State *L) {
	BEGIN();
	char *failed_msg = NULL;
	const octet *pk = NULL, *m = NULL, *sig = NULL;
	char wbuf[P384_UNCOMPRESSED_PK_SIZE];
	octet W = {.len = 0, .max = sizeof(wbuf), .val = wbuf};
	char cbuf[P384_SK_SIZE], dbuf[P384_SK_SIZE];
	octet C = {.len = P384_SK_SIZE, .max = sizeof(cbuf), .val = cbuf};
	octet D = {.len = P384_SK_SIZE, .max = sizeof(dbuf), .val = dbuf};
	const char *err;
	pk = o_arg(L, 1); SAFE_GOTO(pk, "Could not allocate ES384 public key");
	m = o_arg(L, 2); SAFE_GOTO(m, "Could not allocate message");
	sig = o_arg(L, 3); SAFE_GOTO(sig, "Could not allocate ES384 signature");
	SAFE_GOTO(sig->len == P384_SIG_SIZE, "Invalid ES384 signature length: 96 bytes expected");
	err = p384_load_public_key(pk, &W);
	SAFE_GOTO(err == NULL, err);
	memcpy(C.val, sig->val, P384_SK_SIZE);
	memcpy(D.val, sig->val + P384_SK_SIZE, P384_SK_SIZE);
	lua_pushboolean(L, ECP_NIST384_VP_DSA(P384_SHA, &W, (octet*)m, &C, &D) == 0);
end:
	o_free(L, sig);
	o_free(L, m);
	o_free(L, pk);
	if(failed_msg) {
		THROW(failed_msg);
	}
	END(1);
}

/*** Derive an ES384 secret key from 64 bytes of key material.

	d = (OS2IP(okm) mod (n - 1)) + 1, returned as 48 bytes big-endian,
	where n is the order of P-384. The 16 extra bytes keep the bias
	below 2^-128. Used to derive a P-384 key from an HKDF output, as in
	FIPS 186-5 A.2.1 with the key material supplied by the caller.

	@function ES384.derive_secret
	@param okm 64 bytes of key material
	@return a 48-byte secret key
 */
static int p384_derive_secret(lua_State *L) {
	BEGIN();
	char *failed_msg = NULL;
	const octet *okm = NULL;
	octet *sk = NULL;
	okm = o_arg(L, 1); SAFE_GOTO(okm, "Could not allocate key material");
	SAFE_GOTO(okm->len == P384_OKM_SIZE, "Invalid key material length: 64 bytes expected");
	sk = o_new(L, P384_SK_SIZE); SAFE_GOTO(sk, "Could not create ES384 secret key");
	p384_reduce_okm(sk->val, okm->val);
	sk->len = P384_SK_SIZE;
end:
	o_free(L, okm);
	if(failed_msg) {
		THROW(failed_msg);
	}
	END(1);
}

/*** Split a public key into its X and Y coordinates.

	@function ES384.public_xy
	@param pk the public key (96, 97 or 49 bytes)
	@return x, y as 48-byte octets
 */
static int p384_pub_xy(lua_State *L) {
	BEGIN();
	char *failed_msg = NULL;
	const octet *pk = NULL;
	octet *x = NULL, *y = NULL;
	char wbuf[P384_UNCOMPRESSED_PK_SIZE];
	octet W = {.len = 0, .max = sizeof(wbuf), .val = wbuf};
	const char *err;
	pk = o_arg(L, 1); SAFE_GOTO(pk, "Could not allocate ES384 public key");
	err = p384_load_public_key(pk, &W);
	SAFE_GOTO(err == NULL, err);
	x = o_new(L, P384_SK_SIZE); SAFE_GOTO(x, "Could not create x coordinate");
	memcpy(x->val, W.val + 1, P384_SK_SIZE);
	x->len = P384_SK_SIZE;
	y = o_new(L, P384_SK_SIZE); SAFE_GOTO(y, "Could not create y coordinate");
	memcpy(y->val, W.val + 1 + P384_SK_SIZE, P384_SK_SIZE);
	y->len = P384_SK_SIZE;
end:
	o_free(L, pk);
	if(failed_msg) {
		THROW(failed_msg);
	}
	END(2);
}

/*** Compress a public key to 49 bytes (0x02/0x03‖X).

	@function ES384.compress_public_key
	@param pk the public key (96 or 97 bytes)
	@return the 49-byte compressed public key
 */
static int p384_compress_pub(lua_State *L) {
	BEGIN();
	char *failed_msg = NULL;
	const octet *pk = NULL;
	octet *cpk = NULL;
	ECP_NIST384 P;
	char wbuf[P384_UNCOMPRESSED_PK_SIZE];
	octet W = {.len = 0, .max = sizeof(wbuf), .val = wbuf};
	const char *err;
	pk = o_arg(L, 1); SAFE_GOTO(pk, "Could not allocate ES384 public key");
	err = p384_load_public_key(pk, &W);
	SAFE_GOTO(err == NULL, err);
	SAFE_GOTO(ECP_NIST384_fromOctet(&P, &W), "Invalid ES384 public key");
	cpk = o_new(L, P384_COMPRESSED_PK_SIZE); SAFE_GOTO(cpk, "Could not create compressed public key");
	ECP_NIST384_toOctet(cpk, &P, true);
end:
	o_free(L, pk);
	if(failed_msg) {
		THROW(failed_msg);
	}
	END(1);
}

int luaopen_p384(lua_State *L) {
	(void)L;
	const struct luaL_Reg p384_class[] = {
		{"keygen", p384_keygen},
		{"pubgen", p384_pubgen},
		{"pubcheck", p384_pubcheck},
		{"checkpub", p384_pubcheck},
		{"validate", p384_pubcheck},
		{"sign", p384_sign},
		{"verify", p384_verify},
		{"derive_secret", p384_derive_secret},
		{"public_xy", p384_pub_xy},
		{"pubxy", p384_pub_xy},
		{"compress_public_key", p384_compress_pub},
		{NULL, NULL}};
	const struct luaL_Reg p384_methods[] = {
		{NULL, NULL}};
	zen_add_class(L, "p384", p384_class, p384_methods);
	return 1;
}
