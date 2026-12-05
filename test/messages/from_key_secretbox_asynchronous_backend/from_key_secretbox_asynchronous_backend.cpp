// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// The secret box's own from_key on a backend that completes by itself (a stand-in whose
// detail::asynchronous_backend_v is true) stops with the refusal that sends it to a native backend
// (design D6): WebCrypto has no secret box. That error alone: the result kept destroys a box of the
// stand-in's, and its engine adds no refusal of its own.

// clang's -verify reads a directive from one comment line: wrapped, it checks nothing, so each
// whole text stays on one line.
// clang-format off
// expected-error@webcpp/crypto/detail/asynchronous.hpp:* {{webcpp::crypto: WebCrypto has no ChaCha20-Poly1305, XChaCha20-Poly1305, secret box or crypto_box: no form of them, synchronous or asynchronous, runs on the browser's backend; name a native backend for them. On the browser's backend only AES-GCM seals and opens.}}
// clang-format on
#include <webcpp/crypto/secret_key_encryption/secretbox.hpp>

#include <array>
#include <cstdint>

namespace {

/** A backend that completes by itself, as part B's browser backend will. */
struct stand_in_browser {};

}  // namespace

template <>
inline constexpr bool webcpp::crypto::detail::asynchronous_backend_v<stand_in_browser> = true;

/** The secret box on the stand-in. */
using stand_in_secretbox = webcpp::crypto::secret_key_encryption::secretbox<stand_in_browser>;

namespace {

/** Makes a box of the stand-in's and keeps the result. */
bool made() {
    std::array<std::uint8_t, 32> const key{};
    auto const made_box = stand_in_secretbox::from_key(key);
    return made_box.has_value();
}

}  // namespace

// The function is compiled, which is the test; it is never run.
int main() {
    static_cast<void>(&made);
    return 0;
}
