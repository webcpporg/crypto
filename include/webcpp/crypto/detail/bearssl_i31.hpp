// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

/**
 BearSSL's internal i31 big integers, the eleven functions P-256's point decompression calls
 (`p_curve_engine<families::p256, backends::bearssl>::decompress`): their prototypes, copied from
 BearSSL's `src/inner.h`, which no header of crypto's includes (it does not compile as C++). They
 are plain extern functions of `/third_party//bearssl`, which compiles every file of BearSSL's
 `src/`. The test `bearssl_i31_prototypes` compiles this header in C after `inner.h`, so that a
 prototype that differs from BearSSL's is a conflicting declaration, an error.

 It is C's as well as C++'s: `<stdint.h>` and `<stddef.h>` give `uint32_t` and `size_t` in both.
*/
#ifndef WEBCPP_CRYPTO_DETAIL_BEARSSL_I31_HPP
#define WEBCPP_CRYPTO_DETAIL_BEARSSL_I31_HPP

// NOLINTBEGIN(modernize-deprecated-headers,readability-identifier-naming): BearSSL's own names
// and types, declared in a header C compiles too (the prototypes' test)
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** Whether an integer is zero. */
uint32_t br_i31_iszero(const uint32_t* x);

/** a += b over the announced length when ctl is 1; the carry. */
uint32_t br_i31_add(uint32_t* a, const uint32_t* b, uint32_t ctl);

/** a -= b over the announced length when ctl is 1; the borrow. */
uint32_t br_i31_sub(uint32_t* a, const uint32_t* b, uint32_t ctl);

/** An integer of big-endian bytes. */
void br_i31_decode(uint32_t* x, const void* src, size_t len);

/** An integer of big-endian bytes modulo m; 0, x set to 0, when the bytes are not below m. */
uint32_t br_i31_decode_mod(uint32_t* x, const void* src, size_t len, const uint32_t* m);

/** An integer as big-endian bytes. */
void br_i31_encode(void* dst, size_t len, const uint32_t* x);

/** -(1/x) mod 2^31, of an odd x. */
uint32_t br_i31_ninv31(uint32_t x);

/** d = x * y / R mod m, Montgomery's product; d distinct from x, y and m. */
void br_i31_montymul(uint32_t* d, const uint32_t* x, const uint32_t* y, const uint32_t* m,
                     uint32_t m0i);

/** x into Montgomery's form modulo m. */
void br_i31_to_monty(uint32_t* x, const uint32_t* m);

/** x out of Montgomery's form modulo m. */
void br_i31_from_monty(uint32_t* x, const uint32_t* m, uint32_t m0i);

/** x = x^e mod m, x in the normal form on both sides; t1 and t2 of m's size. */
void br_i31_modpow(uint32_t* x, const unsigned char* e, size_t elen, const uint32_t* m,
                   uint32_t m0i, uint32_t* t1, uint32_t* t2);

#ifdef __cplusplus
}
#endif
// NOLINTEND(modernize-deprecated-headers,readability-identifier-naming)

#endif  // WEBCPP_CRYPTO_DETAIL_BEARSSL_I31_HPP
