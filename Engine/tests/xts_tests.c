/*
 * Tests for the CommonCrypto XTS fast path in Engine/crypto/ssl_bindings.h:
 * IEEE 1619 vectors, plus a cross-check against dislocker's own block-by-block
 * XTS implementation on full BitLocker-sized sectors.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "ssl_bindings.h"

static int failures = 0;

#define EXPECT(cond, ...) do { if (!(cond)) { failures++; \
	fprintf(stderr, "FAIL %s:%d: ", __FILE__, __LINE__); \
	fprintf(stderr, __VA_ARGS__); fputc('\n', stderr); } } while (0)

static void hex(const char *s, uint8_t *out, size_t n)
{
	for (size_t i = 0; i < n; i++)
		sscanf(s + 2 * i, "%2hhx", &out[i]);
}

static void ieee1619_vector(const char *k1, const char *k2, uint64_t unit,
                            uint8_t pt_byte, const char *ct_hex)
{
	uint8_t key1[16], key2[16], iv[16] = {0}, pt[32], ct[32], out[32];
	AES_CONTEXT c = {0}, t = {0};

	hex(k1, key1, 16);
	hex(k2, key2, 16);
	hex(ct_hex, ct, 32);
	memset(pt, pt_byte, sizeof(pt));
	memcpy(iv, &unit, sizeof(unit));

	AES_SETENC_KEY(&c, key1, 128);
	AES_SETENC_KEY(&t, key2, 128);
	EXPECT(AES_XTS(&c, &t, AES_ENCRYPT, 32, iv, pt, out) == 0, "encrypt failed");
	EXPECT(memcmp(out, ct, 32) == 0, "IEEE 1619 ciphertext mismatch (unit %llu)",
	       (unsigned long long)unit);
	EXPECT(AES_XTS(&c, &t, AES_DECRYPT, 32, iv, ct, out) == 0, "decrypt failed");
	EXPECT(memcmp(out, pt, 32) == 0, "IEEE 1619 plaintext mismatch");
	AES_FREE(&c);
	AES_FREE(&t);
}

static void cross_check(unsigned key_bits, size_t sector_size)
{
	uint8_t key1[32], key2[32], iv[16], iv_copy[16];
	uint8_t *pt = malloc(sector_size), *fast = malloc(sector_size),
	        *ref = malloc(sector_size), *back = malloc(sector_size);
	AES_CONTEXT c = {0}, t = {0};

	for (int round = 0; round < 64; round++) {
		arc4random_buf(key1, sizeof(key1));
		arc4random_buf(key2, sizeof(key2));
		arc4random_buf(pt, sector_size);
		memset(iv, 0, sizeof(iv));
		uint64_t sector = arc4random() * 7919ULL;
		memcpy(iv, &sector, sizeof(sector));

		AES_SETENC_KEY(&c, key1, key_bits);
		AES_SETENC_KEY(&t, key2, key_bits);

		memcpy(iv_copy, iv, 16);
		EXPECT(AES_XTS(&c, &t, AES_ENCRYPT, sector_size, iv, pt, fast) == 0, "fast enc");
		EXPECT(memcmp(iv, iv_copy, 16) == 0, "fast path modified the iv");
		EXPECT(dis_aes_crypt_xts(&c, &t, AES_ENCRYPT, sector_size, iv_copy, pt, ref) == 0, "ref enc");
		EXPECT(memcmp(fast, ref, sector_size) == 0,
		       "ciphertext differs from reference (%u-bit, %zu bytes)", key_bits, sector_size);

		/* In-place decryption, as dislocker does for reads */
		memcpy(back, fast, sector_size);
		EXPECT(AES_XTS(&c, &t, AES_DECRYPT, sector_size, iv, back, back) == 0, "fast dec");
		EXPECT(memcmp(back, pt, sector_size) == 0, "round trip failed");
	}
	AES_FREE(&c);
	AES_FREE(&t);
	free(pt); free(fast); free(ref); free(back);
}

static void cbc_round_trip(void)
{
	uint8_t key[32], iv[16], iv2[16], pt[512], ct[512], back[512];
	AES_CONTEXT c = {0};
	arc4random_buf(key, sizeof(key));
	arc4random_buf(iv, sizeof(iv));
	arc4random_buf(pt, sizeof(pt));
	memcpy(iv2, iv, 16);
	AES_SETENC_KEY(&c, key, 256);
	EXPECT(AES_CBC(&c, AES_ENCRYPT, sizeof(pt), iv, pt, ct) == 0, "cbc enc");
	EXPECT(memcmp(iv, ct + sizeof(ct) - 16, 16) == 0, "cbc enc iv update");
	EXPECT(AES_CBC(&c, AES_DECRYPT, sizeof(ct), iv2, ct, back) == 0, "cbc dec");
	EXPECT(memcmp(back, pt, sizeof(pt)) == 0, "cbc round trip");
	AES_FREE(&c);
	for (size_t i = 0; i < sizeof(c.key); i++)
		EXPECT(c.key[i] == 0, "key not wiped by AES_FREE");
}

int main(void)
{
	ieee1619_vector("00000000000000000000000000000000",
	                "00000000000000000000000000000000", 0, 0x00,
	                "917cf69ebd68b2ec9b9fe9a3eadda692cd43d2f59598ed858c02c2652fbf922e");
	ieee1619_vector("11111111111111111111111111111111",
	                "22222222222222222222222222222222", 0x3333333333ULL, 0x44,
	                "c454185e6a16936e39334038acef838bfb186fff7480adc4289382ecd6d394f0");
	cross_check(128, 512);
	cross_check(128, 4096);
	cross_check(256, 512);
	cross_check(256, 4096);
	cross_check(256, 8192);
	cbc_round_trip();

	if (failures) {
		fprintf(stderr, "%d failure(s)\n", failures);
		return 1;
	}
	printf("xts_tests: all passed\n");
	return 0;
}
