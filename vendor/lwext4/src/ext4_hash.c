/*
 * Copyright (c) 2013 Grzegorz Kostka (kostka.grzegorz@gmail.com)
 *
 * FreeBSD:
 * Copyright (c) 2010, 2013 Zheng Liu <lz@freebsd.org>
 * Copyright (c) 2012, Vyacheslav Matyushin
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED BY THE REGENTS AND CONTRIBUTORS ``AS IS'' AND
 * ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED.  IN NO EVENT SHALL THE REGENTS OR CONTRIBUTORS BE LIABLE
 * FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
 * DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS
 * OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
 * HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
 * LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
 * OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
 * SUCH DAMAGE.
 *
 */

/** @addtogroup lwext4
 * @{
 */
/**
 * @file  ext4_hash.c
 * @brief Directory indexing hash functions.
 */

#include <ext4_config.h>
#include <ext4_types.h>
#include <ext4_misc.h>
#include <ext4_errno.h>
#include <ext4_debug.h>

#include <string.h>

/*
 * The "half MD4" directory hash of ext3/ext4: three rounds of eight steps over
 * eight words. Rewritten in 2026 for LUKS2 Mounter for Windows, to replace the function
 * that was derived from RSA's MD4 code.
 * Same licence as the rest of this file.
 */
static void ext2_half_md4(uint32_t hash[4], uint32_t data[8])
{
	static const struct {
		uint32_t constant;
		uint8_t word[8];
		uint8_t shift[4];
	} rounds[3] = {
		{0x00000000, {0, 1, 2, 3, 4, 5, 6, 7}, {3, 7, 11, 19}},
		{0x5A827999, {1, 3, 5, 7, 0, 2, 4, 6}, {3, 5, 9, 13}},
		{0x6ED9EBA1, {3, 7, 2, 6, 1, 5, 0, 4}, {3, 9, 11, 15}},
	};
	uint32_t state[4] = {hash[0], hash[1], hash[2], hash[3]};
	int round, step, i;

	for (round = 0; round < 3; round++) {
		for (step = 0; step < 8; step++) {
			/* Each step replaces one word: 0, 3, 2, 1, 0, ... */
			int target = (8 - step) % 4;
			uint32_t p = state[(target + 1) % 4];
			uint32_t q = state[(target + 2) % 4];
			uint32_t r = state[(target + 3) % 4];
			int shift = rounds[round].shift[step % 4];
			uint32_t mix, sum;

			if (round == 0)
				mix = r ^ (p & (q ^ r));	/* p selects q or r */
			else if (round == 1)
				mix = (p & q) | (r & (p | q));	/* majority */
			else
				mix = p ^ q ^ r;		/* parity */

			sum = state[target] + mix + rounds[round].constant +
			      data[rounds[round].word[step]];
			state[target] = (sum << shift) | (sum >> (32 - shift));
		}
	}

	for (i = 0; i < 4; i++)
		hash[i] += state[i];
}

/*
 * Tiny Encryption Algorithm.
 */
static void ext2_tea(uint32_t hash[4], uint32_t data[8])
{
	uint32_t tea_delta = 0x9E3779B9;
	uint32_t sum;
	uint32_t x = hash[0], y = hash[1];
	int n = 16;
	int i = 1;

	while (n-- > 0) {
		sum = i * tea_delta;
		x += ((y << 4) + data[0]) ^ (y + sum) ^ ((y >> 5) + data[1]);
		y += ((x << 4) + data[2]) ^ (x + sum) ^ ((x >> 5) + data[3]);
		i++;
	}

	hash[0] += x;
	hash[1] += y;
}

static uint32_t ext2_legacy_hash(const char *name, int len, int unsigned_char)
{
	uint32_t h0, h1 = 0x12A3FE2D, h2 = 0x37ABE8F9;
	uint32_t multi = 0x6D22F5;
	const unsigned char *uname = (const unsigned char *)name;
	const signed char *sname = (const signed char *)name;
	int val, i;

	for (i = 0; i < len; i++) {
		if (unsigned_char)
			val = (unsigned int)*uname++;
		else
			val = (int)*sname++;

		h0 = h2 + (h1 ^ (val * multi));
		if (h0 & 0x80000000)
			h0 -= 0x7FFFFFFF;
		h2 = h1;
		h1 = h0;
	}

	return (h1 << 1);
}

static void ext2_prep_hashbuf(const char *src, uint32_t slen, uint32_t *dst,
			      int dlen, int unsigned_char)
{
	uint32_t padding = slen | (slen << 8) | (slen << 16) | (slen << 24);
	uint32_t buf_val;
	int len, i;
	int buf_byte;
	const unsigned char *ubuf = (const unsigned char *)src;
	const signed char *sbuf = (const signed char *)src;

	if (slen > (uint32_t)dlen)
		len = dlen;
	else
		len = slen;

	buf_val = padding;

	for (i = 0; i < len; i++) {
		if (unsigned_char)
			buf_byte = (unsigned int)ubuf[i];
		else
			buf_byte = (int)sbuf[i];

		if ((i % 4) == 0)
			buf_val = padding;

		buf_val <<= 8;
		buf_val += buf_byte;

		if ((i % 4) == 3) {
			*dst++ = buf_val;
			dlen -= sizeof(uint32_t);
			buf_val = padding;
		}
	}

	dlen -= sizeof(uint32_t);
	if (dlen >= 0)
		*dst++ = buf_val;

	dlen -= sizeof(uint32_t);
	while (dlen >= 0) {
		*dst++ = padding;
		dlen -= sizeof(uint32_t);
	}
}

int ext2_htree_hash(const char *name, int len, const uint32_t *hash_seed,
		    int hash_version, uint32_t *hash_major,
		    uint32_t *hash_minor)
{
	uint32_t hash[4];
	uint32_t data[8];
	uint32_t major = 0, minor = 0;
	int unsigned_char = 0;

	if (!name || !hash_major)
		return (-1);

	if (len < 1 || len > 255)
		goto error;

	hash[0] = 0x67452301;
	hash[1] = 0xEFCDAB89;
	hash[2] = 0x98BADCFE;
	hash[3] = 0x10325476;

	/* hash_seed is the superblock's s_hash_seed, i.e. little endian. An
	 * all-zero seed means "use the default", as in Linux/e2fsprogs. */
	if (hash_seed && (hash_seed[0] | hash_seed[1] | hash_seed[2] |
			  hash_seed[3])) {
		int i;

		for (i = 0; i < 4; i++)
			hash[i] = to_le32(hash_seed[i]);
	}

	switch (hash_version) {
	case EXT2_HTREE_TEA_UNSIGNED:
		unsigned_char = 1;
		/* FALLTHRU */
	case EXT2_HTREE_TEA:
		while (len > 0) {
			ext2_prep_hashbuf(name, len, data, 16, unsigned_char);
			ext2_tea(hash, data);
			len -= 16;
			name += 16;
		}
		major = hash[0];
		minor = hash[1];
		break;
	case EXT2_HTREE_LEGACY_UNSIGNED:
		unsigned_char = 1;
		/* FALLTHRU */
	case EXT2_HTREE_LEGACY:
		major = ext2_legacy_hash(name, len, unsigned_char);
		break;
	case EXT2_HTREE_HALF_MD4_UNSIGNED:
		unsigned_char = 1;
		/* FALLTHRU */
	case EXT2_HTREE_HALF_MD4:
		while (len > 0) {
			ext2_prep_hashbuf(name, len, data, 32, unsigned_char);
			ext2_half_md4(hash, data);
			len -= 32;
			name += 32;
		}
		major = hash[1];
		minor = hash[2];
		break;
	default:
		goto error;
	}

	major &= ~1;
	if (major == (EXT2_HTREE_EOF << 1))
		major = (EXT2_HTREE_EOF - 1) << 1;
	*hash_major = major;
	if (hash_minor)
		*hash_minor = minor;

	return EOK;

error:
	*hash_major = 0;
	if (hash_minor)
		*hash_minor = 0;
	return ENOTSUP;
}

/**
 * @}
 */
