/* Copyright (c) 2026 WebCpp.org
 *
 * Distributed under the Boost Software License, Version 1.0. (See
 * accompanying file LICENSE_1_0.txt or copy at
 * https://www.boost.org/LICENSE_1_0.txt)
 *
 * The prototypes of BearSSL's internal i31 integers that crypto declares
 * (<webcpp/crypto/detail/bearssl_i31.hpp>, which P-256's decompression on BearSSL calls) are
 * BearSSL's own: this C program includes BearSSL's src/inner.h, which does not compile as C++,
 * then crypto's header, so that a prototype that differs is a conflicting declaration, an error
 * of the compile; and it takes each function's address as the type crypto declares. */
/* BearSSL's own header, at its own warnings: MSVC's /W4 warns in it (C4244), which BearSSL's
 * build does not ask for; crypto's header after it keeps every warning, a differing prototype's
 * C4028 among them, an error under /WX. */
#ifdef _MSC_VER
#pragma warning(push, 0)
#endif
#include "inner.h"
#ifdef _MSC_VER
#pragma warning(pop)
#endif

#include <webcpp/crypto/detail/bearssl_i31.hpp>

int main(void) {
    uint32_t (*const iszero)(const uint32_t*) = br_i31_iszero;
    uint32_t (*const add)(uint32_t*, const uint32_t*, uint32_t) = br_i31_add;
    uint32_t (*const sub)(uint32_t*, const uint32_t*, uint32_t) = br_i31_sub;
    void (*const decode)(uint32_t*, const void*, size_t) = br_i31_decode;
    uint32_t (*const decode_mod)(uint32_t*, const void*, size_t, const uint32_t*) =
        br_i31_decode_mod;
    void (*const encode)(void*, size_t, const uint32_t*) = br_i31_encode;
    uint32_t (*const ninv31)(uint32_t) = br_i31_ninv31;
    void (*const montymul)(uint32_t*, const uint32_t*, const uint32_t*, const uint32_t*, uint32_t) =
        br_i31_montymul;
    void (*const to_monty)(uint32_t*, const uint32_t*) = br_i31_to_monty;
    void (*const from_monty)(uint32_t*, const uint32_t*, uint32_t) = br_i31_from_monty;
    void (*const modpow)(uint32_t*, const unsigned char*, size_t, const uint32_t*, uint32_t,
                         uint32_t*, uint32_t*) = br_i31_modpow;
    /* 0 when every address is taken, which it is: the test is the compile. */
    return iszero && add && sub && decode && decode_mod && encode && ninv31 && montymul &&
                   to_monty && from_monty && modpow
               ? 0
               : 1;
}
