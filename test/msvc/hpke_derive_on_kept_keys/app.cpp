// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// The MSVC twin of test/messages/hpke_derive_on_kept_keys/hpke_derive_on_kept_keys.cpp: the same
// program does not compile on MSVC, whose text is not checked; clang checks it there.
//
// An HPKE suite whose key pairs are on the test-only opaque backend's form that completes by itself
// (test/backends/opaque.hpp), whose keys never leave it and which takes no secret key,
// refuses async_derive_from_seed with the text that names imports_secret_keys_v and
// async_generate, and with that error alone (review 9 M2).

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

/** Derives a key pair from a seed, asynchronously, on that suite. */
void derived(webcpp::asio::io_context& context) {
    static constexpr std::array<std::uint8_t, 32> seed{1};
    suite::async_derive_from_seed(context.get_executor(), seed,
                                  [](boost::system::error_code, suite::recipient_keypair_type) {});
}

}  // namespace

// The function is compiled, which is the test; it is never run.
