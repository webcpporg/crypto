// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// Poly1305's async_authenticate, the static member and the free form, on a backend that completes
// by itself (a stand-in whose detail::asynchronous_backend_v is true) stops where it is called
// (design D15): on MSVC the compile fails. The text is checked on clang, in
// test/messages/async_authenticate_asynchronous_backend.
#include <webcpp/crypto/async.hpp>
#include <webcpp/crypto/authenticators/poly1305.hpp>

#include <webcpp/asio/io_context.hpp>

#include <boost/system/error_code.hpp>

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

/** Authenticates asynchronously through the static member and the free form. */
void authenticated() {
    std::array<std::uint8_t, 32> const key{};
    std::array<std::uint8_t, 5> const message{'h', 'e', 'l', 'l', 'o'};
    webcpp::asio::io_context context;
    auto const completion = [](boost::system::error_code, stand_in_poly1305::result_type) {};
    stand_in_poly1305::async_authenticate(context.get_executor(), key, message, completion);
    webcpp::crypto::single_use_key_authentication::async_authenticate<stand_in_poly1305>(
        context.get_executor(), key, message, completion);
}

}  // namespace

// The function is compiled, which is the test; it is never run.
int main() {
    static_cast<void>(&authenticated);
    return 0;
}
