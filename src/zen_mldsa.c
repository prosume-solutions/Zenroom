/* This file is part of Zenroom (https://zenroom.dyne.org)
 *
 * Copyright (C) 2026 Dyne.org foundation
 * ML-DSA-65 and ML-DSA-87 (FIPS 204), contributed by PROSUME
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

/* ML-DSA-65 and ML-DSA-87 for the QP module, next to ML-DSA-44.

   The functions behave like the mldsa44_* ones in zen_qp.c, with two
   differences that FIPS 204 users usually need:

   - keypair(seed) is ML-DSA.KeyGen_internal: the same 32-byte seed gives
     the same keys in every FIPS 204 implementation;
   - the context string (0 to 255 bytes) may be given as an octet or a
     Lua string, in signature() and verify() alike.

   The parameter sets come from lib/pqclean/ml-dsa-44 compiled with
   DILITHIUM_MODE 3 and 5 (see lib/pqclean/Makefile). */

#include <stddef.h>
#include <stdint.h>

#include <zen_error.h>
#include <zen_octet.h>
#include <zenroom.h>
#include <lua_functions.h>

#define MLDSA_SEED_BYTES 32
#define MLDSA_RND_BYTES 32
#define MLDSA_MAX_CTX 255

typedef int (*mldsa_keypair_f)(uint8_t *pk, uint8_t *sk, const uint8_t *seed);
typedef int (*mldsa_pubgen_f)(uint8_t *pk, uint8_t *sk);
typedef int (*mldsa_sign_f)(uint8_t *sig, size_t *siglen,
			    const uint8_t *m, size_t mlen,
			    const uint8_t *ctx, size_t ctxlen,
			    const uint8_t *sk, const uint8_t *rnd);
typedef int (*mldsa_verify_f)(const uint8_t *sig, size_t siglen,
			      const uint8_t *m, size_t mlen,
			      const uint8_t *ctx, size_t ctxlen,
			      const uint8_t *pk);

typedef struct {
	const char *name;
	int pk_bytes, sk_bytes, sig_bytes;
	mldsa_keypair_f keypair;
	mldsa_pubgen_f pubgen;
	mldsa_sign_f sign;
	mldsa_verify_f verify;
} mldsa_params;

extern int pqcrystals_ml_dsa_65_zen_keypair(uint8_t *pk, uint8_t *sk, const uint8_t *seed);
extern int pqcrystals_ml_dsa_65_zen_pub_gen(uint8_t *pk, uint8_t *sk);
extern int pqcrystals_ml_dsa_65_zen_signature(uint8_t *sig, size_t *siglen, const uint8_t *m, size_t mlen, const uint8_t *ctx, size_t ctxlen, const uint8_t *sk, const uint8_t *rnd);
extern int pqcrystals_ml_dsa_65_ref_verify(const uint8_t *sig, size_t siglen, const uint8_t *m, size_t mlen, const uint8_t *ctx, size_t ctxlen, const uint8_t *pk);

extern int pqcrystals_ml_dsa_87_zen_keypair(uint8_t *pk, uint8_t *sk, const uint8_t *seed);
extern int pqcrystals_ml_dsa_87_zen_pub_gen(uint8_t *pk, uint8_t *sk);
extern int pqcrystals_ml_dsa_87_zen_signature(uint8_t *sig, size_t *siglen, const uint8_t *m, size_t mlen, const uint8_t *ctx, size_t ctxlen, const uint8_t *sk, const uint8_t *rnd);
extern int pqcrystals_ml_dsa_87_ref_verify(const uint8_t *sig, size_t siglen, const uint8_t *m, size_t mlen, const uint8_t *ctx, size_t ctxlen, const uint8_t *pk);

static const mldsa_params MLDSA65 = {
	"ML-DSA-65", 1952, 4032, 3309,
	pqcrystals_ml_dsa_65_zen_keypair, pqcrystals_ml_dsa_65_zen_pub_gen,
	pqcrystals_ml_dsa_65_zen_signature, pqcrystals_ml_dsa_65_ref_verify };

static const mldsa_params MLDSA87 = {
	"ML-DSA-87", 2592, 4896, 4627,
	pqcrystals_ml_dsa_87_zen_keypair, pqcrystals_ml_dsa_87_zen_pub_gen,
	pqcrystals_ml_dsa_87_zen_signature, pqcrystals_ml_dsa_87_ref_verify };

/* Optional context at stack position n: nil or absent means empty. */
static const octet *mldsa_ctx_arg(lua_State *L, int n, const char **err) {
	*err = NULL;
	if(lua_gettop(L) < n || lua_isnil(L, n)) return NULL;
	const octet *ctx = o_arg(L, n);
	if(!ctx) { *err = "Could not allocate context"; return NULL; }
	if(ctx->len > MLDSA_MAX_CTX) {
		o_free(L, ctx);
		*err = "Invalid ML-DSA context: at most 255 bytes";
		return NULL;
	}
	return ctx;
}

/* keypair([seed]) -> { private = sk, public = pk } */
static int mldsa_keypair(lua_State *L, const mldsa_params *P) {
	BEGIN();
	const char *failed_msg = NULL;
	uint8_t seed[MLDSA_SEED_BYTES];
	const octet *in = NULL;
	octet *sk = NULL, *pk = NULL;
	if(lua_gettop(L) >= 1 && !lua_isnil(L, 1)) {
		in = o_arg(L, 1); SAFE_GOTO(in, "Could not allocate seed");
		SAFE_GOTO(in->len == MLDSA_SEED_BYTES, "Invalid ML-DSA seed: 32 bytes expected");
		memcpy(seed, in->val, MLDSA_SEED_BYTES);
	} else {
		zenroom_t *Z = zen_get_context(L);
		SAFE_GOTO(zen_rng_fill(Z, seed, sizeof(seed)) == 0, "Random generator unavailable");
	}
	lua_createtable(L, 0, 2);
	sk = o_new(L, P->sk_bytes); SAFE_GOTO(sk, "Could not create private key");
	lua_setfield(L, -2, "private");
	pk = o_new(L, P->pk_bytes); SAFE_GOTO(pk, "Could not create public key");
	lua_setfield(L, -2, "public");
	P->keypair((uint8_t*)pk->val, (uint8_t*)sk->val, seed);
	pk->len = P->pk_bytes;
	sk->len = P->sk_bytes;
end:
	memset(seed, 0, sizeof(seed));
	o_free(L, in);
	if(failed_msg) {
		THROW(failed_msg);
	}
	END(1);
}

/* pubgen(sk) -> pk */
static int mldsa_pubgen(lua_State *L, const mldsa_params *P) {
	BEGIN();
	const char *failed_msg = NULL;
	const octet *sk = NULL;
	octet *pk = NULL;
	sk = o_arg(L, 1); SAFE_GOTO(sk, "Could not allocate private key");
	SAFE_GOTO(sk->len == P->sk_bytes, "Invalid size for ML-DSA private key");
	pk = o_new(L, P->pk_bytes); SAFE_GOTO(pk, "Could not create public key");
	P->pubgen((uint8_t*)pk->val, (uint8_t*)sk->val);
	pk->len = P->pk_bytes;
end:
	o_free(L, sk);
	if(failed_msg) {
		THROW(failed_msg);
	}
	END(1);
}

/* signature(sk, m [, ctx]) -> sig

   Hedged signing (FIPS 204 rnd from Zenroom's RNG). With an external
   all-zero RNG seed, as in the test suite, rnd is 32 zero bytes: the
   deterministic variant. Same rule as mldsa44_signature. */
static int mldsa_signature(lua_State *L, const mldsa_params *P) {
	BEGIN();
	const char *failed_msg = NULL;
	uint8_t rnd[MLDSA_RND_BYTES];
	const octet *sk = NULL, *m = NULL, *ctx = NULL;
	octet *sig = NULL;
	const char *err = NULL;
	size_t siglen = 0;
	zenroom_t *Z = zen_get_context(L);
	sk = o_arg(L, 1); SAFE_GOTO(sk, "Could not allocate private key");
	SAFE_GOTO(sk->len == P->sk_bytes, "Invalid size for ML-DSA private key");
	m = o_arg(L, 2); SAFE_GOTO(m, "Could not allocate message");
	ctx = mldsa_ctx_arg(L, 3, &err); SAFE_GOTO(err == NULL, err);
	int zero_seed = 0;
	if(Z->random_external) {
		int sum = 0;
		for(int i = 0; i < 64; i++) sum += Z->random_seed[i];
		zero_seed = (sum == 0);
	}
	if(zero_seed) memset(rnd, 0, sizeof(rnd));
	else SAFE_GOTO(zen_rng_fill(Z, rnd, sizeof(rnd)) == 0, "Random generator unavailable");
	sig = o_new(L, P->sig_bytes); SAFE_GOTO(sig, "Could not create signature");
	SAFE_GOTO(P->sign((uint8_t*)sig->val, &siglen,
			  (uint8_t*)m->val, m->len,
			  ctx ? (uint8_t*)ctx->val : NULL, ctx ? ctx->len : 0,
			  (uint8_t*)sk->val, rnd) == 0
		  && siglen == (size_t)P->sig_bytes,
		  "Could not sign the message");
	sig->len = (int)siglen;
end:
	memset(rnd, 0, sizeof(rnd));
	o_free(L, ctx);
	o_free(L, m);
	o_free(L, sk);
	if(failed_msg) {
		THROW(failed_msg);
	}
	END(1);
}

/* verify(pk, sig, m [, ctx]) -> boolean (argument order as mldsa44_verify) */
static int mldsa_verify(lua_State *L, const mldsa_params *P) {
	BEGIN();
	const char *failed_msg = NULL;
	const octet *pk = NULL, *sig = NULL, *m = NULL, *ctx = NULL;
	const char *err = NULL;
	pk = o_arg(L, 1); SAFE_GOTO(pk, "Could not allocate public key");
	SAFE_GOTO(pk->len == P->pk_bytes, "Invalid size for ML-DSA public key");
	sig = o_arg(L, 2); SAFE_GOTO(sig, "Could not allocate signature");
	m = o_arg(L, 3); SAFE_GOTO(m, "Could not allocate message");
	ctx = mldsa_ctx_arg(L, 4, &err); SAFE_GOTO(err == NULL, err);
	lua_pushboolean(L, P->verify((uint8_t*)sig->val, (size_t)sig->len,
				     (uint8_t*)m->val, m->len,
				     ctx ? (uint8_t*)ctx->val : NULL, ctx ? ctx->len : 0,
				     (uint8_t*)pk->val) == 0);
end:
	o_free(L, ctx);
	o_free(L, m);
	o_free(L, sig);
	o_free(L, pk);
	if(failed_msg) {
		THROW(failed_msg);
	}
	END(1);
}

static int mldsa_len_check(lua_State *L, int expected) {
	BEGIN();
	const octet *o = o_arg(L, 1); SAFE(o, "Could not allocate argument");
	lua_pushboolean(L, o->len == expected);
	o_free(L, o);
	END(1);
}

int mldsa65_keypair(lua_State *L)   { return mldsa_keypair(L, &MLDSA65); }
int mldsa65_pubgen(lua_State *L)    { return mldsa_pubgen(L, &MLDSA65); }
int mldsa65_signature(lua_State *L) { return mldsa_signature(L, &MLDSA65); }
int mldsa65_verify(lua_State *L)    { return mldsa_verify(L, &MLDSA65); }
int mldsa65_pubcheck(lua_State *L)  { return mldsa_len_check(L, MLDSA65.pk_bytes); }
int mldsa65_sigcheck(lua_State *L)  { return mldsa_len_check(L, MLDSA65.sig_bytes); }

int mldsa87_keypair(lua_State *L)   { return mldsa_keypair(L, &MLDSA87); }
int mldsa87_pubgen(lua_State *L)    { return mldsa_pubgen(L, &MLDSA87); }
int mldsa87_signature(lua_State *L) { return mldsa_signature(L, &MLDSA87); }
int mldsa87_verify(lua_State *L)    { return mldsa_verify(L, &MLDSA87); }
int mldsa87_pubcheck(lua_State *L)  { return mldsa_len_check(L, MLDSA87.pk_bytes); }
int mldsa87_sigcheck(lua_State *L)  { return mldsa_len_check(L, MLDSA87.sig_bytes); }
