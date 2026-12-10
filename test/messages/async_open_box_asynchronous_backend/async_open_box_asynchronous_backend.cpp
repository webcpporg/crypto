// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// The box form secret_key_encryption::async_open of a crypto_box, which WebCrypto lacks, on a
// backend that completes by itself (a stand-in whose detail::asynchronous_backend_v is true) stops
// with the refusal naming the backends that have it (design D6), and with that error alone: it
// fires before any member of the box is named (ruling P12). The box is a parameter, since making
// one would run the stand-in's engine.

// clang's -verify reads a directive from one comment line: wrapped, it checks nothing, so each
// whole text stays on one line.
// clang-format off
// expected-error@webcpp/crypto/detail/capabilities.hpp:* {{webcpp::crypto: a backend that completes by itself has no X25519-XSalsa20-Poly1305 box: no form of it, synchronous or asynchronous, runs on it. The backends that have it: sodium (native, wasip2, wasip3, emscripten).}}
// clang-format on
#include <webcpp/crypto/async.hpp>
#include <webcpp/crypto/public_key_encryption/box.hpp>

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

/** A crypto_box on the stand-in. */
using stand_in_box =
    webcpp::crypto::public_key_encryption::basic_box<webcpp::crypto::families::box_xsalsa20poly1305,
                                                     stand_in_browser>;

namespace {

/** Opens asynchronously through the box form. */
void opened(stand_in_box& box) {
    std::array<std::uint8_t, 24> const nonce{};
    std::array<std::uint8_t, 5> data{'h', 'e', 'l', 'l', 'o'};
    std::array<std::uint8_t, 16> const tag{};
    webcpp::asio::io_context context;
    webcpp::crypto::secret_key_encryption::async_open(context.get_executor(), box, nonce, data, tag,
                                                      [](boost::system::error_code) {});
}

}  // namespace

// The function is compiled, which is the test; it is never run.
int main() {
    static_cast<void>(&opened);
    return 0;
}
