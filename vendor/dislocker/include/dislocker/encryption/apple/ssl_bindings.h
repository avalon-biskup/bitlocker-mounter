/* Added to dislocker for BitLocker Mounter by avalon-biskup, based on ../openssl/ssl_bindings.h. Last changed 2026-12-26. */
/* -*- coding: utf-8 -*- */
/* -*- mode: c -*- */
/*
 * Dislocker -- enables to read/write on BitLocker encrypted partitions under
 * Linux
 * Copyright (C) 2026 Arm Ltd.
 *
 * This program is free software; you can redistribute it and/or
 * modify it under the terms of the GNU General Public License
 * as published by the Free Software Foundation; either version 2
 * of the License, or (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program; if not, write to the Free Software
 * Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA  02110-1301,
 * USA.
 */
/*
 * LOCAL PATCH: AES and SHA-256 from macOS itself (CommonCrypto) instead of OpenSSL, so the
 * result has no other dependency and runs on any macOS version the app supports.
 */
#ifndef SSL_BINDINGS_H
#define SSL_BINDINGS_H

#include <stdint.h>
#include <stdlib.h>
#define __STDC_WANT_LIB_EXT1__ 1
#include <string.h>

#include <CommonCrypto/CommonCryptor.h>
#include <CommonCrypto/CommonDigest.h>

#define AES_ENCRYPT 1
#define AES_DECRYPT 0

typedef struct {
	unsigned char key[32];
	size_t len;
} dis_cc_aes_ctx;

#define AES_CONTEXT                     dis_cc_aes_ctx

static inline int dis_cc_set_key(AES_CONTEXT *ctx, const unsigned char *key, size_t key_bits)
{
	size_t len = key_bits / 8;
	if (len != 16 && len != 24 && len != 32)
		return 1;
	memcpy(ctx->key, key, len);
	ctx->len = len;
	return 0;
}

/*
 * Cryptors are per thread, so sectors can be processed in parallel, and keep their expanded key.
 * Any failure stops the program: the callers can't report one, and wrong data must never be
 * written to a drive.
 */
struct dis_cc_slot {
	CCCryptorRef c;
	CCOperation op;
	CCOptions options;
	size_t klen;
	unsigned char key[32];
};

static inline void dis_cc_crypt(const AES_CONTEXT *ctx, int mode, CCOptions options, size_t size,
	const unsigned char *iv, const void *input, void *output)
{
	static __thread struct dis_cc_slot slots[6];
	static __thread unsigned int next;
	struct dis_cc_slot *s = NULL;
	CCOperation op = mode == AES_ENCRYPT ? kCCEncrypt : kCCDecrypt;
	size_t moved = 0;

	for (unsigned int i = 0; i < 6 && !s; i++)
		if (slots[i].c && slots[i].op == op && slots[i].options == options && slots[i].klen == ctx->len && !memcmp(slots[i].key, ctx->key, ctx->len))
			s = &slots[i];

	if (!s)
	{
		s = &slots[next++ % 6];
		if (s->c)
			CCCryptorRelease(s->c);
		s->c = NULL;
		if (CCCryptorCreate(op, kCCAlgorithmAES, options, ctx->key, ctx->len, iv, &s->c) != kCCSuccess || !s->c)
			abort();
		s->op = op; s->options = options; s->klen = ctx->len;
		memcpy(s->key, ctx->key, ctx->len);
	}
	else if (!(options & kCCOptionECBMode) && CCCryptorReset(s->c, iv) != kCCSuccess)
		abort();

	if (size % kCCBlockSizeAES128 || CCCryptorUpdate(s->c, input, size, output, size, &moved) != kCCSuccess || moved != size)
		abort();
}

/* XTS, with the sector's tweaks computed first so that AES runs over many blocks at once */
static inline int dis_cc_aes_crypt_xts(const AES_CONTEXT *crypt_ctx, const AES_CONTEXT *tweak_ctx, int mode,
	size_t size, const unsigned char *iv, const unsigned char *input, unsigned char *output)
{
	uint64_t t[2], tweak[512], x[512];

	if (!size || size % 16)
		abort(); /* sectors are whole blocks: no ciphertext stealing */
	dis_cc_crypt(tweak_ctx, AES_ENCRYPT, kCCOptionECBMode, 16, NULL, iv, t);
	while (size)
	{
		size_t n = size < sizeof(x) ? size : sizeof(x);
		memcpy(x, input, n);
		for (size_t i = 0; i < n / 8; i += 2)
		{
			uint64_t carry = t[1] >> 63;
			tweak[i] = t[0]; tweak[i + 1] = t[1];
			x[i] ^= t[0]; x[i + 1] ^= t[1];
			t[1] = (t[1] << 1) | (t[0] >> 63);
			t[0] = (t[0] << 1) ^ (carry * 0x87);
		}
		dis_cc_crypt(crypt_ctx, mode, kCCOptionECBMode, n, NULL, x, x);
		for (size_t i = 0; i < n / 8; i++)
			x[i] ^= tweak[i];
		memcpy(output, x, n);
		input += n; output += n; size -= n;
	}
	return 0;
}

#define SHA256(data, size, md)                               CC_SHA256((data), (CC_LONG)(size), (md))
#define AES_SETENC_KEY(ctx, key, size)                       dis_cc_set_key(ctx, key, size)
#define AES_SETDEC_KEY(ctx, key, size)                       dis_cc_set_key(ctx, key, size)
#define AES_FREE(ctx)                                        memset_s((ctx)->key, sizeof((ctx)->key), 0, sizeof((ctx)->key))
#define AES_ECB_ENC(ctx, mode, in, out)                      dis_cc_crypt(ctx, mode, kCCOptionECBMode, 16, NULL, in, out)
#define AES_CBC(ctx, mode, size, iv, in, out)                dis_cc_crypt(ctx, mode, 0, size, iv, in, out)

#include "dislocker/encryption/aes-xts.h"
#define AES_XEX(ctx1, ctx2, mode, size, iv, in, out)         dis_aes_crypt_xex(ctx1, ctx2, mode, size, iv, in, out)
#define AES_XTS(ctx1, ctx2, mode, size, iv, in, out)         dis_cc_aes_crypt_xts(ctx1, ctx2, mode, size, iv, in, out)

#endif /* SSL_BINDINGS_H */
