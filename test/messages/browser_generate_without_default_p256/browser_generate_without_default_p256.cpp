// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// A P-256 key pair generated on the browser's backend in a program that does not link
// /webcpp/crypto//p256-default (design D6, doc/browser.adoc): the generation draws its scalar and
// computes the public key on the family's native default backend, BearSSL, so the build stops with
// the generated refusal that names that line, and with that error alone (final review B, m6).

// clang's -verify reads a directive from one comment line: wrapped, it checks nothing, so the
// whole text stays on one line.
// clang-format off
// expected-error@webcpp/crypto/detail/browser/public_keys.hpp:* {{webcpp::crypto: P-256's default backend on this target is BearSSL, which is not linked, and no other backend there replaces it. Add /webcpp/crypto//p256-default, the default's library on every target, to the program's Jamfile, as in: exe app : app.cpp /webcpp/crypto//crypto /webcpp/crypto//p256-default ; The backends that have it: bearssl (native, wasip2, wasip3, emscripten), browser (emscripten, with bearssl linked). (without b2: define WEBCPP_CRYPTO_HAS_BEARSSL=1 and link BearSSL built with webcpp's src/canary_bearssl.c)}}
// clang-format on
#include <webcpp/crypto/backends/browser.hpp>
#include <webcpp/crypto/curves/p256.hpp>

#include <array>
#include <cstdint>

namespace {

namespace crypto = webcpp::crypto;
using keypair = crypto::curves::p256::basic_keypair<crypto::backends::browser>;

}  // namespace

int main() {
    return keypair::generate().has_value() ? 0 : 1;
}
