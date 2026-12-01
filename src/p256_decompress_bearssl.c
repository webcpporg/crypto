/* Copyright (c) 2026 WebCpp.org
 *
 * Distributed under the Boost Software License, Version 1.0. (See
 * accompanying file LICENSE_1_0.txt or copy at
 * https://www.boost.org/LICENSE_1_0.txt)
 *
 * The y of a compressed P-256 point on BearSSL, compiled into /third_party//bearssl with BearSSL's
 * own defines and its internal header (src/inner.h), which no header of webcpp::crypto reaches:
 * BearSSL decodes uncompressed points alone, and its i31 big integers, the arithmetic its RSA and
 * its generic curve code run on, compute the square root SEC 1's section 2.3.4 gives for a prime p
 * that is 3 mod 4, y = (x^3 - 3x + b)^((p + 1) / 4) mod p. The root is squared and compared with
 * x^3 - 3x + b, so an x that is no point's x is refused, never given a wrong y; y is negated when
 * its parity is not the prefix's. The point found is then checked by the caller as every point is
 * (backends/bearssl.hpp's valid_point). Its inputs are public, a peer's key. */
#include "inner.h"

#include <string.h>

/* An i31 integer of P-256's size: the announced bit length, then 9 words of 31 bits. */
#define P256_WORDS 10

/* p, the field prime, 2^256 - 2^224 + 2^192 + 2^96 - 1 (FIPS 186-5; SEC 2). */
static const unsigned char p256_prime[32] = {
    0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
};

/* b, of the curve's equation y^2 = x^3 - 3x + b (FIPS 186-5; SEC 2). */
static const unsigned char p256_b[32] = {
    0x5a, 0xc6, 0x35, 0xd8, 0xaa, 0x3a, 0x93, 0xe7, 0xb3, 0xeb, 0xbd, 0x55, 0x76, 0x98, 0x86, 0xbc,
    0x65, 0x1d, 0x06, 0xb0, 0xcc, 0x53, 0xb0, 0xf6, 0x3b, 0xce, 0x3c, 0x3e, 0x27, 0xd2, 0x60, 0x4b,
};

/* (p + 1) / 4, the exponent of the square root. */
static const unsigned char p256_root_exponent[32] = {
    0x3f, 0xff, 0xff, 0xff, 0xc0, 0x00, 0x00, 0x00, 0x40, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x40, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
};

/* a = a + b mod m, both below m. */
static void mod_add(uint32_t* a, const uint32_t* b, const uint32_t* m) {
    uint32_t const carry = br_i31_add(a, b, 1);
    /* Subtracted when the sum carried out or is not below m (no borrow). */
    br_i31_sub(a, m, carry | (br_i31_sub(a, m, 0) ^ 1U));
}

/* a = a - b mod m, both below m. */
static void mod_sub(uint32_t* a, const uint32_t* b, const uint32_t* m) {
    br_i31_add(a, m, br_i31_sub(a, b, 1));
}

/* Writes y of the point whose x and compressed prefix (02: y even, 03: y odd) are given, and
 * returns 1; returns 0, writing nothing, for another prefix, an x not below p, or an x for which
 * x^3 - 3x + b has no square root modulo p. */
int webcpp_bearssl_p256_decompress(unsigned char prefix, const unsigned char* x_bytes,
                                   unsigned char* y_bytes);

int webcpp_bearssl_p256_decompress(unsigned char prefix, const unsigned char* x_bytes,
                                   unsigned char* y_bytes) {
    uint32_t modulus[P256_WORDS];
    uint32_t x_form[P256_WORDS];
    uint32_t b_form[P256_WORDS];
    uint32_t square[P256_WORDS];
    uint32_t right_side[P256_WORDS];
    uint32_t three_x[P256_WORDS];
    uint32_t root[P256_WORDS];
    uint32_t root_form[P256_WORDS];
    uint32_t scratch_one[P256_WORDS];
    uint32_t scratch_two[P256_WORDS];
    uint32_t inverse;
    if (prefix != 0x02 && prefix != 0x03) {
        return 0;
    }
    br_i31_decode(modulus, p256_prime, sizeof p256_prime);
    inverse = br_i31_ninv31(modulus[1]);
    if (!br_i31_decode_mod(x_form, x_bytes, 32, modulus)) {
        return 0;
    }
    br_i31_decode_mod(b_form, p256_b, sizeof p256_b, modulus);
    /* x^3 - 3x + b, in Montgomery's form. */
    br_i31_to_monty(x_form, modulus);
    br_i31_to_monty(b_form, modulus);
    br_i31_montymul(square, x_form, x_form, modulus, inverse);
    br_i31_montymul(right_side, square, x_form, modulus, inverse);
    memcpy(three_x, x_form, sizeof three_x);
    mod_add(three_x, x_form, modulus);
    mod_add(three_x, x_form, modulus);
    mod_sub(right_side, three_x, modulus);
    mod_add(right_side, b_form, modulus);
    /* The root, from the right side as an integer modulo p. */
    memcpy(root, right_side, sizeof root);
    br_i31_from_monty(root, modulus, inverse);
    br_i31_modpow(root, p256_root_exponent, sizeof p256_root_exponent, modulus, inverse,
                  scratch_one, scratch_two);
    /* Squared, in Montgomery's form, it must be the right side: else x is no point's x. */
    memcpy(root_form, root, sizeof root_form);
    br_i31_to_monty(root_form, modulus);
    br_i31_montymul(square, root_form, root_form, modulus, inverse);
    if (memcmp(square, right_side, sizeof square) != 0) {
        return 0;
    }
    if ((root[1] & 1U) != (uint32_t)(prefix & 1U)) {
        if (br_i31_iszero(root)) {
            return 0; /* y = 0 has no odd form; no point of P-256 has it */
        }
        memcpy(scratch_one, modulus, sizeof scratch_one);
        br_i31_sub(scratch_one, root, 1);
        memcpy(root, scratch_one, sizeof root);
    }
    br_i31_encode(y_bytes, 32, root);
    return 1;
}
