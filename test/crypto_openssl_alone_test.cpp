// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// <webcpp/crypto.hpp> in a program that links OpenSSL alone: the header compiles on every
// target that builds OpenSSL, aes256_gcm.hpp included, whose default on WASI, BearSSL, is not
// linked and refuses only where it is called, and the program seals with the type that names
// OpenSSL. Ed25519's and X25519's formats headers compile without libsodium, their default, and
// P-256's without BearSSL, its default, as well: their value codecs reach the backend only where
// they are called (design R14).

#include <webcpp/crypto.hpp>
#include <webcpp/crypto/curves/ed25519/formats.hpp>
#include <webcpp/crypto/curves/p256/formats.hpp>
#include <webcpp/crypto/curves/x25519/formats.hpp>
#include <webcpp/test/exit_status.hpp>

#include <boost/core/lightweight_test.hpp>

#include <array>
#include <cstdint>

#if !defined(WEBCPP_CRYPTO_HAS_OPENSSL) || defined(WEBCPP_CRYPTO_HAS_BEARSSL)
#error "the test links /webcpp/crypto//openssl alone"
#endif

int main() {
    namespace crypto = webcpp::crypto;
    using aead = crypto::ciphers::gcm<crypto::ciphers::aes256<crypto::backends::openssl>>;
    std::array<std::uint8_t, 32> const key{};
    std::array<std::uint8_t, 12> const nonce{};
    std::array<std::uint8_t, 16> data{};
    auto made = aead::from_key(key);
    BOOST_TEST(made && made->seal(nonce, {}, data).has_value());
    return webcpp::test::exit_status(boost::report_errors());
}
