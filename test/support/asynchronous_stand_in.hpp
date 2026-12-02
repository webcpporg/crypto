// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// A backend that completes by itself, as part B's browser backend will, whose key pairs live in
// WebCrypto (design D7): it is only named, never defined, and no key pair of it is made. The tests
// that include this header ask the traits about its types: crypto::can_sign and crypto::can_verify
// (test/async_p256_test.cpp), the private formats' refusals on every curve whose key pair takes an
// asynchronous backend (test/formats_asynchronous_test.cpp, test/p256_formats_bearssl_test.cpp and
// the message tests pkcs8_on_asynchronous_ed25519, raw_on_asynchronous_x25519 and
// pkcs8_on_asynchronous_p256).

#ifndef WEBCPP_TEST_CRYPTO_SUPPORT_ASYNCHRONOUS_STAND_IN_HPP
#define WEBCPP_TEST_CRYPTO_SUPPORT_ASYNCHRONOUS_STAND_IN_HPP

#include <webcpp/crypto/detail/asynchronous.hpp>

/** A backend that completes by itself: named, never defined. */
struct stand_in_async_backend;

/** The stand-in completes by itself. */
template <>
inline constexpr bool webcpp::crypto::detail::asynchronous_backend_v<stand_in_async_backend> = true;

#endif  // WEBCPP_TEST_CRYPTO_SUPPORT_ASYNCHRONOUS_STAND_IN_HPP
