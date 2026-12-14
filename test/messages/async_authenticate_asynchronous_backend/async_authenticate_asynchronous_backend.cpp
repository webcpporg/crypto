// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// Poly1305's async_authenticate, the static member and the free
// single_use_key_authentication::async_authenticate, on a backend that completes by itself (a
// stand-in whose detail::asynchronous_backend_v is true) stops with the refusal naming the backends
// that have it (design D15), and with that error alone: the free form meets the refusal through the
// member it calls, and no engine is named (ruling P12).

// clang's -verify reads a directive from one comment line: wrapped, it checks nothing, so each
// whole text stays on one line.
// clang-format off
// expected-error@webcpp/crypto/detail/capabilities.hpp:* {{webcpp::crypto: a backend that completes by itself has no Poly1305: no form of the single-use key authenticator, synchronous or asynchronous, runs on it. The backends that have it: sodium (native, wasip2, wasip3, emscripten), openssl (native, wasip2, wasip3), bitcoin_crypto (native).}}
// clang-format on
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
