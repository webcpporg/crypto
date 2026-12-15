// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

#include "support/timing_seam.hpp"

#include <webcpp/crypto/authenticators/poly1305.hpp>
#include <webcpp/crypto/backends/bitcoin_crypto.hpp>
#include <webcpp/crypto/ciphers/aes.hpp>
#include <webcpp/crypto/ciphers/chacha20.hpp>
#include <webcpp/test/exit_status.hpp>

#include "support/timing_coverage.hpp"

#include <boost/core/lightweight_test.hpp>

namespace {

namespace crypto = webcpp::crypto;
using crypto::backends::bitcoin_crypto;

// The ciphers: the AES block cipher.
void cover_ciphers() {
    webcpp::test::cover_aes<crypto::ciphers::aes128<bitcoin_crypto>>("aes128", "bitcoin_crypto");
    webcpp::test::cover_aes<crypto::ciphers::aes192<bitcoin_crypto>>("aes192", "bitcoin_crypto");
    webcpp::test::cover_aes<crypto::ciphers::aes256<bitcoin_crypto>>("aes256", "bitcoin_crypto");
}

}  // namespace

int main() {
    cover_ciphers();
    webcpp::test::cover_stream_cipher<crypto::ciphers::chacha20<bitcoin_crypto>>("chacha20",
                                                                                 "bitcoin_crypto");
    webcpp::test::cover_single_use_key_authenticator<
        crypto::authenticators::poly1305<bitcoin_crypto>>("poly1305", "bitcoin_crypto");
    using cipher = crypto::ciphers::combined_chacha20_poly1305<bitcoin_crypto>;
    std::array<std::uint8_t, 32> key{};
    std::array<std::uint8_t, 12> nonce{};
    std::array<std::uint8_t, 17> frame{};
    for (auto bytes : {std::span(frame).first(17), std::span(frame).first(15)}) {
        webcpp::test::require_enters("combined_chacha20_poly1305::seal", [&] {
            BOOST_TEST(cipher::seal(key, nonce, {}, bytes).has_value() == (bytes.size() == 17));
        });
        webcpp::test::require_enters("combined_chacha20_poly1305::open", [&] {
            BOOST_TEST(cipher::open(key, nonce, {}, bytes).has_value() == (bytes.size() == 17));
        });
    }
    return webcpp::test::exit_status(boost::report_errors());
}
