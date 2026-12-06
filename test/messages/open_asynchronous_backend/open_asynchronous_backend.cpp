// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// ChaCha20-Poly1305's own open on a backend that completes by itself (a stand-in whose
// detail::asynchronous_backend_v is true) stops with the refusal naming the backends that have it,
// as its asynchronous forms do (design D6): WebCrypto has no ChaCha20-Poly1305, so async_open would
// not complete there either. That error alone: no engine is reached. The object is a parameter,
// since making one would run the stand-in's engine.

// clang's -verify reads a directive from one comment line: wrapped, it checks nothing, so each
// whole text stays on one line.
// clang-format off
// expected-error@webcpp/crypto/detail/capabilities.hpp:* {{webcpp::crypto: a backend that completes by itself has no ChaCha20-Poly1305: no form of it, synchronous or asynchronous, runs on it. The backends that have it: sodium (native, wasip2, wasip3, emscripten), bearssl (native, wasip2, wasip3, emscripten), openssl (native, wasip2, wasip3).}}
// clang-format on
#include <webcpp/crypto/ciphers/aead.hpp>

#include <array>
#include <cstdint>

namespace {

/** A backend that completes by itself, as part B's browser backend will. */
struct stand_in_browser {};

}  // namespace

template <>
inline constexpr bool webcpp::crypto::detail::asynchronous_backend_v<stand_in_browser> = true;

/** ChaCha20-Poly1305 on the stand-in. */
using stand_in_aead =
    webcpp::crypto::ciphers::basic_chacha20_poly1305<webcpp::crypto::families::chacha20_poly1305,
                                                     stand_in_browser>;

namespace {

/** Opens with an object of the stand-in's. */
bool opened(stand_in_aead& aead) {
    std::array<std::uint8_t, 12> const nonce{};
    std::array<std::uint8_t, 5> data{'h', 'e', 'l', 'l', 'o'};
    std::array<std::uint8_t, 16> const tag{};
    return aead.open(nonce, {}, data, tag).has_value();
}

}  // namespace

// The function is compiled, which is the test; it is never run.
int main() {
    static_cast<void>(&opened);
    return 0;
}
