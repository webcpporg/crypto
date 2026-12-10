// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// The MSVC twin of test/messages/hpke_seam_on_kept_keys/hpke_seam_on_kept_keys.cpp: the same
// program does not compile on MSVC, whose text is not checked; clang checks it there.
//
// The test seam's asynchronous form (detail::hpke_access::async_begin_sending_with_ephemeral_seed)
// on an HPKE suite whose key pairs are on the test-only opaque backend's form that completes by
// itself, which takes no secret key, refuses with the text that says the ephemeral seed cannot
// enter it, and with that error alone (review 9 M2).

#include "../../backends/opaque.hpp"

#include <webcpp/asio/io_context.hpp>
#include <webcpp/crypto/async.hpp>
#include <webcpp/crypto/backends/sodium.hpp>
#include <webcpp/crypto/public_key_encryption/hpke.hpp>

#include <boost/system/error_code.hpp>

#include <array>
#include <cstdint>
#include <span>

namespace {

namespace hpke = webcpp::crypto::public_key_encryption::hpke;
using suite = hpke::suite<
    hpke::key_encapsulation::x25519_hkdf_sha256, hpke::key_derivation::hkdf_sha256,
    hpke::cipher::chacha20_poly1305,
    hpke::backends<webcpp::test::opaque_backend::opaque_async, webcpp::crypto::backends::sodium>>;

/** Sets up a sender through the seam, asynchronously, on that suite. */
void seamed(webcpp::asio::io_context& context, suite::public_key_type const& recipient) {
    static constexpr std::array<std::uint8_t, 32> seed{1};
    webcpp::crypto::detail::hpke_access::async_begin_sending_with_ephemeral_seed<suite>(
        context.get_executor(), seed, recipient, std::span<std::uint8_t const>{}, nullptr, nullptr,
        [](boost::system::error_code, suite::sender_context_type) {});
}

}  // namespace

// The function is compiled, which is the test; it is never run.
