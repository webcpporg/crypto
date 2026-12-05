// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// Poly1305, RFC 8439's one-time authenticator, on libsodium, through its default type,
// authenticators::poly1305<>, whose backend is libsodium on every target: RFC 8439's known answers
// against the test's portable reference, every guard, forgeries, the empty message, the key as a
// secret and overlapping spans (support/authenticator_checks.hpp).

#include <webcpp/crypto/authenticators/poly1305.hpp>
#include <webcpp/crypto/supports.hpp>
#include <webcpp/test/exit_status.hpp>

#include "support/authenticator_checks.hpp"

#include <boost/core/lightweight_test.hpp>

#include <type_traits>

namespace crypto = webcpp::crypto;

using poly1305 = crypto::authenticators::poly1305<>;

// The default is libsodium on every target, ChaCha20's and ChaCha20-Poly1305's, and the type names
// its family as the capability table does.
static_assert(std::is_same_v<crypto::default_backend_t<crypto::families::poly1305>,
                             crypto::backends::sodium>);
static_assert(std::is_same_v<poly1305, crypto::authenticators::poly1305<crypto::backends::sodium>>);
static_assert(std::is_same_v<poly1305::family_type, crypto::families::poly1305>);
static_assert(std::is_same_v<poly1305::name_type, crypto::families::poly1305>);
static_assert(std::is_same_v<poly1305::backend_type, crypto::backends::sodium>);
static_assert(crypto::supports_v<poly1305, crypto::backends::sodium>);
static_assert(noexcept(poly1305::authenticate({}, {})));
static_assert(noexcept(crypto::single_use_key_authentication::authenticate<poly1305>({}, {})));

int main() {
    webcpp::test::check_single_use_key_authenticator<poly1305>();
    return webcpp::test::exit_status(boost::report_errors());
}
