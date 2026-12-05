// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// The crypto_box's own from_keys, its result kept, on a backend that completes by itself (a
// stand-in whose detail::asynchronous_backend_v is true) stops where it is called (design D6): on
// MSVC the compile fails. The text is checked on clang, in
// test/messages/from_keys_box_asynchronous_backend.
#include <webcpp/crypto/public_key_encryption/box.hpp>

namespace {

/** A backend that completes by itself, as part B's browser backend will. */
struct stand_in_browser {};

}  // namespace

template <>
inline constexpr bool webcpp::crypto::detail::asynchronous_backend_v<stand_in_browser> = true;

/** The crypto_box on the stand-in. */
using stand_in_box =
    webcpp::crypto::public_key_encryption::basic_box<webcpp::crypto::families::box_xsalsa20poly1305,
                                                     stand_in_browser>;

namespace {

/** Makes a box of the stand-in's from key pairs given and keeps the result. */
bool made(stand_in_box::keypair_type const& own_keypair,
          stand_in_box::public_key_type const& peer_public_key) {
    auto const made_box = stand_in_box::from_keys(own_keypair, peer_public_key);
    return made_box.has_value();
}

}  // namespace

// The function is compiled, which is the test; it is never run.
int main() {
    static_cast<void>(&made);
    return 0;
}
