// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// hpke::async_begin_sending on a suite whose backend completes by itself (a stand-in whose
// detail::asynchronous_backend_v is true, as part B's browser backend will) stops the build with
// the refusal that says WebCrypto has no HPKE (ruling R8), and with that error alone: no engine is
// reached.

// clang's -verify reads a directive from one comment line: wrapped, it checks nothing, so each
// whole text stays on one line.
// clang-format off
// expected-error@webcpp/crypto/async.hpp:* {{webcpp::crypto: WebCrypto has no HPKE; the asynchronous HPKE calls run on a native backend.}}
// clang-format on
#include <webcpp/crypto/async.hpp>
#include <webcpp/crypto/public_key_encryption/hpke.hpp>

#include <webcpp/asio/io_context.hpp>

#include <boost/system/error_code.hpp>

#include <cstdint>
#include <span>

namespace {

/** A backend that completes by itself, as part B's browser backend will. */
struct stand_in_browser {};

}  // namespace

template <>
inline constexpr bool webcpp::crypto::detail::asynchronous_backend_v<stand_in_browser> = true;

namespace {

namespace hpke = webcpp::crypto::public_key_encryption::hpke;
using suite =
    hpke::suite<hpke::key_encapsulation::x25519_hkdf_sha256, hpke::key_derivation::hkdf_sha256,
                hpke::cipher::chacha20_poly1305, stand_in_browser>;

/** Sets up a sender asynchronously. */
void sent(webcpp::crypto::curves::x25519::public_key const& recipient_public_key) {
    webcpp::asio::io_context context;
    hpke::async_begin_sending<suite>(context.get_executor(), recipient_public_key,
                                     std::span<std::uint8_t const>{},
                                     [](boost::system::error_code, suite::sender_context_type) {});
}

}  // namespace

int main() {
    static_cast<void>(&sent);
    return 0;
}
