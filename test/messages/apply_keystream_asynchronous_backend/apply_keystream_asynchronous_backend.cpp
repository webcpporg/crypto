// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// ChaCha20's own apply_keystream on a backend that completes by itself (a stand-in whose
// detail::asynchronous_backend_v is true) stops with the refusal naming the backends that have it,
// as its asynchronous forms do (design D6): WebCrypto has no ChaCha20. That error alone: no engine
// is reached. The object is a parameter, since making one would run the stand-in's engine.

// clang's -verify reads a directive from one comment line: wrapped, it checks nothing, so each
// whole text stays on one line.
// clang-format off
// expected-error@webcpp/crypto/detail/capabilities.hpp:* {{webcpp::crypto: a backend that completes by itself has no ChaCha20: no form of the raw stream cipher, synchronous or asynchronous, runs on it. The backends that have it: sodium (native, wasip2, wasip3, emscripten), bearssl (native, wasip2, wasip3, emscripten), openssl (native, wasip2, wasip3), bitcoin_crypto (native).}}
// clang-format on
#include <webcpp/crypto/ciphers/chacha20.hpp>

#include <array>
#include <cstdint>

namespace {

/** A backend that completes by itself, as part B's browser backend will. */
struct stand_in_browser {};

}  // namespace

template <>
inline constexpr bool webcpp::crypto::detail::asynchronous_backend_v<stand_in_browser> = true;

/** ChaCha20 on the stand-in. */
using stand_in_chacha20 = webcpp::crypto::ciphers::chacha20<stand_in_browser>;

namespace {

/** Applies the keystream with an object of the stand-in's. */
bool applied(stand_in_chacha20& cipher) {
    std::array<std::uint8_t, 12> const nonce{};
    std::array<std::uint8_t, 5> data{'h', 'e', 'l', 'l', 'o'};
    return cipher.apply_keystream(nonce, data, 0).has_value();
}

}  // namespace

// The function is compiled, which is the test; it is never run.
int main() {
    static_cast<void>(&applied);
    return 0;
}
