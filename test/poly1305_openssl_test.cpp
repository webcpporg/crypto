// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// Poly1305, RFC 8439's one-time authenticator, on OpenSSL, on native, wasip2 and wasip3: RFC 8439's
// known answers against the test's portable reference, every guard, forgeries, the empty message,
// the key as a secret and overlapping spans (support/authenticator_checks.hpp).
// poly1305_openssl_memory_resource compiles this source again natively with
// WEBCPP_CRYPTO_OPENSSL_MEMORY_RESOURCE and never installs the adapter: every form, static and
// free, authenticate and verify, gives memory_functions_not_installed, a matching tag's verify
// included, never authentication_failed (Review Focus 6), and no tag.

#include <webcpp/crypto/authenticators/poly1305.hpp>
#include <webcpp/crypto/backends/openssl.hpp>
#include <webcpp/crypto/supports.hpp>
#include <webcpp/test/exit_status.hpp>

#include "support/authenticator_checks.hpp"

#include <boost/core/lightweight_test.hpp>

#include <type_traits>

#ifdef WEBCPP_CRYPTO_OPENSSL_MEMORY_RESOURCE
#include <array>
#include <cstdint>
#include <memory_resource>

/** The program's resource, which the adapter would send OpenSSL's allocations to: never installed.
 */
std::pmr::memory_resource& webcpp::crypto::openssl_memory_resource() noexcept {
    return *std::pmr::new_delete_resource();
}
#endif

namespace crypto = webcpp::crypto;

using poly1305 = crypto::authenticators::poly1305<crypto::backends::openssl>;

static_assert(std::is_same_v<poly1305::family_type, crypto::families::poly1305>);
static_assert(std::is_same_v<poly1305::backend_type, crypto::backends::openssl>);
static_assert(crypto::supports_v<poly1305, crypto::backends::openssl>);
static_assert(noexcept(poly1305::authenticate({}, {})));
static_assert(noexcept(poly1305::verify({}, {}, {})));

namespace {

#ifdef WEBCPP_CRYPTO_OPENSSL_MEMORY_RESOURCE
/**
 * Without the adapter, every form gives memory_functions_not_installed, a matching tag included,
 * which a broken backend never turns into authentication_failed.
 */
void check_memory_functions_not_installed() {
    namespace single_use_key_authentication = crypto::single_use_key_authentication;
    // RFC 8439 section 2.5.2's key and message, and its tag, which matches them.
    auto const key = webcpp::test::from_hex(webcpp::test::poly1305_cases[0].key);
    auto const message = webcpp::test::from_hex(webcpp::test::poly1305_cases[0].message);
    auto const tag = webcpp::test::from_hex(webcpp::test::poly1305_cases[0].tag);
    auto const expected = crypto::error::memory_functions_not_installed;
    BOOST_TEST(poly1305::authenticate(key, message).error() == expected);
    BOOST_TEST(single_use_key_authentication::authenticate<poly1305>(key, message).error() ==
               expected);
    BOOST_TEST(poly1305::verify(key, message, tag).error() == expected);
    BOOST_TEST(single_use_key_authentication::verify<poly1305>(key, message, tag).error() ==
               expected);
    std::array<std::uint8_t, 16> wrong_tag{};
    BOOST_TEST(poly1305::verify(key, message, wrong_tag).error() == expected);
    // The guards still come first, reading no byte.
    BOOST_TEST(poly1305::authenticate(std::span(key).first(31), message).error() ==
               crypto::error::invalid_key_size);
    BOOST_TEST(poly1305::verify(key, message, std::span(tag).first(15)).error() ==
               crypto::error::invalid_tag_size);
}
#endif

}  // namespace

int main() {
#ifdef WEBCPP_CRYPTO_OPENSSL_MEMORY_RESOURCE
    check_memory_functions_not_installed();
#else
    webcpp::test::check_single_use_key_authenticator<poly1305>();
#endif
    return webcpp::test::exit_status(boost::report_errors());
}
