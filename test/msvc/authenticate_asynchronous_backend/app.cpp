// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// Poly1305's authenticate, the static member and the free form, on a backend that completes by
// itself (a stand-in whose detail::asynchronous_backend_v is true) stops where it is called
// (design D15): on MSVC the compile fails. The text is checked on clang, in
// test/messages/authenticate_asynchronous_backend.
#include <webcpp/crypto/authenticators/poly1305.hpp>

#include <array>
#include <cstdint>

namespace {

/** A backend that completes by itself, as part B's browser backend will. */
struct stand_in_browser {};

}  // namespace

template <>
inline constexpr bool webcpp::crypto::detail::asynchronous_backend_v<stand_in_browser> = true;

/** Poly1305 on the stand-in. */
using stand_in_poly1305 = webcpp::crypto::authenticators::poly1305<stand_in_browser>;

namespace {

/** Authenticates through the static member and the free form. */
bool authenticated() {
    std::array<std::uint8_t, 32> const key{};
    std::array<std::uint8_t, 5> const message{'h', 'e', 'l', 'l', 'o'};
    return stand_in_poly1305::authenticate(key, message).has_value() &&
           webcpp::crypto::single_use_key_authentication::authenticate<stand_in_poly1305>(key,
                                                                                          message)
               .has_value();
}

}  // namespace

// The function is compiled, which is the test; it is never run.
int main() {
    static_cast<void>(&authenticated);
    return 0;
}
