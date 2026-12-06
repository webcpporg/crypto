// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// A P-256 public key made on the browser's backend in a program that does not link
// /webcpp/crypto//p256-default (owner decision 8, design D6, T69): a browser P-256 key's point is
// checked, decompressed and, for a key pair, computed by the family's native default backend,
// BearSSL, so the build stops with the generated refusal that names that line, and with that error
// alone. Unlike Ed25519's and X25519's, P-256's line is needed by every browser key of the family:
// a public key's from_bytes, from_secret and generate alike.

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
using public_key = crypto::curves::p256::basic_public_key<crypto::backends::browser>;

}  // namespace

int main() {
    std::array<std::uint8_t, 65> point{};
    point[0] = 0x04;
    return public_key::from_bytes(point).has_value() ? 0 : 1;
}
