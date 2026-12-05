// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// ChaCha20's own apply_keystream on a backend that completes by itself (a stand-in whose
// detail::asynchronous_backend_v is true) stops where it is called (design D6): on MSVC the compile
// fails. The text is checked on clang, in test/messages/apply_keystream_asynchronous_backend.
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
