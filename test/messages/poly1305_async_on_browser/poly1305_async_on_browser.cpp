// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// Poly1305 on the browser's backend, which WebCrypto lacks (design D12), in its asynchronous form
// alone, the free single_use_key_authentication::async_authenticate: the build stops with the one
// refusal that names the native backends that have it (T106), and with that error alone (review 11
// M1).

// clang's -verify reads a directive from one comment line: wrapped, it checks nothing, so the
// whole text stays on one line.
// clang-format off
// expected-error@webcpp/crypto/detail/capabilities.hpp:* {{webcpp::crypto: WebCrypto has no Poly1305: no form of the single-use key authenticator, synchronous or asynchronous, runs on the browser's backend. The backends that have it: sodium (native, wasip2, wasip3, emscripten), openssl (native, wasip2, wasip3), bitcoin_crypto (native).}}
// clang-format on
#include <webcpp/crypto/async.hpp>
#include <webcpp/crypto/authenticators/poly1305.hpp>
#include <webcpp/crypto/backends/browser.hpp>

#include <webcpp/asio/io_context.hpp>

#include <boost/system/error_code.hpp>

#include <array>
#include <cstdint>

namespace {

namespace crypto = webcpp::crypto;
/** Poly1305 on the browser's backend. */
using poly1305 = crypto::authenticators::poly1305<crypto::backends::browser>;

}  // namespace

int main() {
    webcpp::asio::io_context context;
    std::array<std::uint8_t, 32> const key{};
    std::array<std::uint8_t, 5> const message{'h', 'e', 'l', 'l', 'o'};
    crypto::single_use_key_authentication::async_authenticate<poly1305>(context.get_executor(), key,
                                                                        message, [](auto, auto) {});
    return 0;
}
