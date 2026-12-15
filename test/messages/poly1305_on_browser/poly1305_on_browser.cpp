// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// Poly1305 on the browser's backend, which WebCrypto lacks (design D12), in its synchronous form
// alone, authenticate: the build stops with the one refusal that names the native backends that
// have it (T106), and with that error alone. Its asynchronous form has its own test.

// clang's -verify reads a directive from one comment line: wrapped, it checks nothing, so the
// whole text stays on one line.
// clang-format off
// expected-error@webcpp/crypto/detail/capabilities.hpp:* {{webcpp::crypto: WebCrypto has no Poly1305: no form of the single-use key authenticator, synchronous or asynchronous, runs on the browser's backend. The backends that have it: sodium (native, wasip2, wasip3, emscripten), openssl (native, wasip2, wasip3), bitcoin_crypto (native).}}
// clang-format on
#include <webcpp/crypto/authenticators/poly1305.hpp>
#include <webcpp/crypto/backends/browser.hpp>

#include <array>
#include <cstdint>

namespace {

namespace crypto = webcpp::crypto;
/** Poly1305 on the browser's backend. */
using poly1305 = crypto::authenticators::poly1305<crypto::backends::browser>;

}  // namespace

int main() {
    std::array<std::uint8_t, 32> const key{};
    std::array<std::uint8_t, 5> const message{'h', 'e', 'l', 'l', 'o'};
    return poly1305::authenticate(key, message).has_value() ? 0 : 1;
}
