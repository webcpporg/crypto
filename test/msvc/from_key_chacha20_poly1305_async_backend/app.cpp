// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// ChaCha20-Poly1305's own from_key, its result kept, on a backend that completes by itself (a
// stand-in whose detail::asynchronous_backend_v is true) stops where it is called (design D6): on
// MSVC the compile fails. The text is checked on clang, in
// test/messages/from_key_chacha20_poly1305_asynchronous_backend.
#include <webcpp/crypto/ciphers/chacha20_poly1305.hpp>

#include <array>
#include <cstdint>

namespace {

/** A backend that completes by itself, as part B's browser backend will. */
struct stand_in_browser {};

}  // namespace

template <>
inline constexpr bool webcpp::crypto::detail::asynchronous_backend_v<stand_in_browser> = true;

/** ChaCha20-Poly1305 on the stand-in. */
using stand_in_aead = webcpp::crypto::ciphers::chacha20_poly1305<stand_in_browser>;

namespace {

/** Makes an object of the stand-in's and keeps the result. */
bool made() {
    std::array<std::uint8_t, 32> const key{};
    auto const made_aead = stand_in_aead::from_key(key);
    return made_aead.has_value();
}

}  // namespace

// The function is compiled, which is the test; it is never run.
int main() {
    static_cast<void>(&made);
    return 0;
}
