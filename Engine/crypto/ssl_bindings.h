/*
 * MacLocker - CommonCrypto backend for dislocker.
 *
 * dislocker selects its crypto library through a header named
 * "ssl_bindings.h" that defines a small set of AES and SHA-256 macros.
 * Upstream ships mbedTLS and OpenSSL versions; this one uses Apple's
 * CommonCrypto, which uses the CPU's AES instructions and needs no
 * third-party library in the app bundle.
 *
 * XTS is implemented here on top of multi-block ECB, so each sector is
 * one CommonCrypto call instead of one call per 16-byte block.
 *
 * Copyright (C) 2026 MacLocker contributors
 *
 * This program is free software; you can redistribute it and/or modify it
 * under the terms of the GNU General Public License as published by the Free
 * Software Foundation; either version 2 of the License, or (at your option)
 * any later version.
 */
#ifndef SSL_BINDINGS_H
#define SSL_BINDINGS_H

#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include <CommonCrypto/CommonCryptor.h>
#include <CommonCrypto/CommonDigest.h>

#define AES_ENCRYPT 1
#define AES_DECRYPT 0

#define DIS_CC_MAX_KEY_BYTES 32

typedef struct dis_cc_aes_ctx {
	uint8_t key[DIS_CC_MAX_KEY_BYTES];
	size_t key_len;
	/* Lazily created cryptors, indexed by AES_ENCRYPT / AES_DECRYPT */
	CCCryptorRef ecb[2];
	CCCryptorRef cbc[2];
} dis_cc_aes_ctx;

#define AES_CONTEXT dis_cc_aes_ctx

static inline void dis_cc_release(AES_CONTEXT *ctx)
{
	for (int i = 0; i < 2; i++) {
		if (ctx->ecb[i]) CCCryptorRelease(ctx->ecb[i]);
		if (ctx->cbc[i]) CCCryptorRelease(ctx->cbc[i]);
		ctx->ecb[i] = NULL;
		ctx->cbc[i] = NULL;
	}
}

static inline int dis_cc_set_key(AES_CONTEXT *ctx, const unsigned char *key,
                                 unsigned int key_bits)
{
	size_t len = key_bits / 8;
	if (!ctx || !key || (len != 16 && len != 24 && len != 32))
		return 1;
	dis_cc_release(ctx);
	memcpy(ctx->key, key, len);
	ctx->key_len = len;
	return 0;
}

static inline void dis_cc_free(AES_CONTEXT *ctx)
{
	if (!ctx)
		return;
	dis_cc_release(ctx);
	/* volatile write so the compiler cannot drop the wipe */
	volatile uint8_t *p = ctx->key;
	for (size_t i = 0; i < sizeof(ctx->key); i++)
		p[i] = 0;
	ctx->key_len = 0;
}

static inline CCCryptorRef dis_cc_cryptor(AES_CONTEXT *ctx, int mode, int cbc)
{
	int dir = (mode == AES_ENCRYPT) ? AES_ENCRYPT : AES_DECRYPT;
	CCCryptorRef *slot = cbc ? &ctx->cbc[dir] : &ctx->ecb[dir];
	if (*slot == NULL) {
		CCCryptorStatus st = CCCryptorCreateWithMode(
			dir == AES_ENCRYPT ? kCCEncrypt : kCCDecrypt,
			cbc ? kCCModeCBC : kCCModeECB,
			kCCAlgorithmAES, ccNoPadding,
			NULL, ctx->key, ctx->key_len, NULL, 0, 0, 0, slot);
		if (st != kCCSuccess) {
			*slot = NULL;
			return NULL;
		}
	}
	return *slot;
}

/* Runs ECB over a whole buffer (size must be a multiple of 16). */
static inline int dis_cc_ecb(AES_CONTEXT *ctx, int mode, size_t size,
                             const unsigned char *in, unsigned char *out)
{
	CCCryptorRef c = dis_cc_cryptor(ctx, mode, 0);
	size_t moved = 0;
	if (!c || (size % 16) != 0)
		return 1;
	if (CCCryptorUpdate(c, in, size, out, size, &moved) != kCCSuccess || moved != size)
		return 1;
	return 0;
}

/* Same contract as mbedtls_aes_crypt_cbc: iv is updated in place. */
static inline int dis_cc_cbc(AES_CONTEXT *ctx, int mode, size_t size,
                             unsigned char iv[16], const unsigned char *in,
                             unsigned char *out)
{
	CCCryptorRef c = dis_cc_cryptor(ctx, mode, 1);
	unsigned char next_iv[16];
	size_t moved = 0;
	if (!c || (size % 16) != 0)
		return 1;
	if (size == 0)
		return 0;
	if (mode != AES_ENCRYPT)
		memcpy(next_iv, in + size - 16, 16);
	if (CCCryptorReset(c, iv) != kCCSuccess)
		return 1;
	if (CCCryptorUpdate(c, in, size, out, size, &moved) != kCCSuccess || moved != size)
		return 1;
	if (mode == AES_ENCRYPT)
		memcpy(iv, out + size - 16, 16);
	else
		memcpy(iv, next_iv, 16);
	return 0;
}

/* Multiplies an XTS tweak by x in GF(2^128), little-endian convention. */
static inline void dis_cc_xts_mul_x(uint8_t t[16])
{
	uint8_t carry = 0;
	for (int i = 0; i < 16; i++) {
		uint8_t next = (uint8_t)(t[i] >> 7);
		t[i] = (uint8_t)((t[i] << 1) | carry);
		carry = next;
	}
	if (carry)
		t[0] ^= 0x87;
}

/*
 * XTS-AES for whole sectors (IEEE 1619). size must be a multiple of 16,
 * which BitLocker sectors always are, so ciphertext stealing is not needed.
 * iv holds the data unit (sector) number and is not modified.
 */
static inline int dis_cc_xts(AES_CONTEXT *crypt_ctx, AES_CONTEXT *tweak_ctx,
                             int mode, size_t size, const unsigned char *iv,
                             const unsigned char *in, unsigned char *out)
{
	uint8_t stack_tweaks[4096];
	uint8_t *tweaks = stack_tweaks;
	uint8_t t[16];
	int ret = 1;

	if ((size % 16) != 0 || size == 0)
		return 1;
	if (size > sizeof(stack_tweaks)) {
		tweaks = malloc(size);
		if (!tweaks)
			return 1;
	}

	if (dis_cc_ecb(tweak_ctx, AES_ENCRYPT, 16, iv, t))
		goto out;

	for (size_t off = 0; off < size; off += 16) {
		memcpy(tweaks + off, t, 16);
		for (int i = 0; i < 16; i++)
			out[off + i] = in[off + i] ^ t[i];
		dis_cc_xts_mul_x(t);
	}

	if (dis_cc_ecb(crypt_ctx, mode, size, out, out))
		goto out;

	for (size_t i = 0; i < size; i++)
		out[i] ^= tweaks[i];
	ret = 0;

out:
	memset(t, 0, sizeof(t));
	memset(tweaks, 0, size);
	if (tweaks != stack_tweaks)
		free(tweaks);
	return ret;
}

#define SHA256(input, len, output) \
	CC_SHA256((const void *)(input), (CC_LONG)(len), (unsigned char *)(output))

#define AES_SETENC_KEY(ctx, key, size)  dis_cc_set_key(ctx, key, size)
#define AES_SETDEC_KEY(ctx, key, size)  dis_cc_set_key(ctx, key, size)
#define AES_FREE(ctx)                   dis_cc_free(ctx)
#define AES_ECB_ENC(ctx, mode, in, out) dis_cc_ecb(ctx, mode, 16, in, out)
#define AES_CBC(ctx, mode, size, iv, in, out) \
	dis_cc_cbc(ctx, mode, size, iv, in, out)

#include "dislocker/encryption/aes-xts.h"
#define AES_XEX(ctx1, ctx2, mode, size, iv, in, out) \
	dis_aes_crypt_xex(ctx1, ctx2, mode, size, iv, in, out)
#define AES_XTS(ctx1, ctx2, mode, size, iv, in, out) \
	dis_cc_xts(ctx1, ctx2, mode, size, iv, in, out)

#endif /* SSL_BINDINGS_H */
