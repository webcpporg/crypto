// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

#include "support/bitcoin_crypto.hpp"

#include <webcpp/crypto/authenticators/poly1305.hpp>
#include <webcpp/crypto/backends/bitcoin_crypto.hpp>
#include <webcpp/crypto/ciphers/aes.hpp>
#include <webcpp/crypto/ciphers/chacha20.hpp>
#include <webcpp/crypto/ciphers/chacha20_poly1305.hpp>

#include <boost/core/lightweight_test.hpp>
#include "support/aead_checks.hpp"
#include "support/aes_checks.hpp"
#include "support/authenticator_checks.hpp"
#include "support/stream_cipher_checks.hpp"

#include <algorithm>
#include <array>
#include <cstdint>
#include <iostream>
#include <span>
#include <vector>

namespace {
namespace crypto = webcpp::crypto;
using backend = crypto::backends::bitcoin_crypto;
using stream = crypto::ciphers::chacha20<backend>;
using mac = crypto::authenticators::poly1305<backend>;
using aead = crypto::ciphers::combined_chacha20_poly1305<backend>;
static_assert(crypto::supports_v<stream, backend> && crypto::supports_v<mac, backend>);
static_assert(crypto::supports_v<crypto::ciphers::aes128<backend>, backend>);
static_assert(crypto::supports_v<crypto::ciphers::aes192<backend>, backend>);
static_assert(crypto::supports_v<crypto::ciphers::aes256<backend>, backend>);
static_assert(crypto::supports_capability_v<crypto::capabilities::aes_block, backend>);
static_assert(
    crypto::supports_capability_v<crypto::capabilities::combined_chacha20_poly1305, backend>);
static_assert(crypto::supports_capability_v<crypto::capabilities::aes256_cbc_no_padding, backend>);
static_assert(!crypto::supports_capability_v<crypto::capabilities::chacha20_poly1305, backend>);
static_assert(!crypto::supports_capability_v<crypto::capabilities::xchacha20_poly1305, backend>);

void combined() {
    using webcpp::test::from_hex;
    for (auto const& v : webcpp::test::chacha20_poly1305_cases) {
        auto key = from_hex(v.key);
        auto nonce = from_hex(v.nonce);
        auto aad = from_hex(v.associated_data);
        auto plain = from_hex(v.plaintext);
        auto sealed = from_hex(v.ciphertext);
        auto tag = from_hex(v.tag);
        sealed.insert(sealed.end(), tag.begin(), tag.end());
        auto frame = plain;
        frame.resize(plain.size() + aead::tag_size);
        aead::key_type k(key);
        aead::nonce_type n(nonce);
        BOOST_TEST(aead::seal(k, n, aad, frame));
        BOOST_TEST(frame == sealed);
        auto opened = aead::open(k, n, aad, frame);
        BOOST_TEST(opened && opened->data() == frame.data() && std::ranges::equal(*opened, plain));

        auto const reject = [&] {
            auto const outcome = aead::open(k, n, aad, frame);
            BOOST_TEST(!outcome && outcome.error() == crypto::error::authentication_failed);
            BOOST_TEST(std::ranges::all_of(std::span(frame).first(plain.size()),
                                           [](auto b) { return b == 0; }));
        };
        for (std::size_t const pos : {std::size_t{0}, sealed.size() - 1}) {
            frame = sealed;
            frame[pos] ^= 1U;
            reject();
        }
        frame = sealed;
        aad.push_back(7);
        reject();
    }
}

void combined_boundaries() {
    std::array<std::uint8_t, 32> key{};
    std::array<std::uint8_t, 12> nonce{};
    std::array<std::uint8_t, 16> empty{};
    // tag::provider[]
    using cipher = crypto::ciphers::combined_chacha20_poly1305<backend>;
    auto const sealed = cipher::seal(key, nonce, {}, empty);
    if (!sealed) {
        BOOST_ERROR("seal failed");
        return;
    }
    // end::provider[]
    auto result = aead::open(key, nonce, {}, empty);
    BOOST_TEST(result && result->empty());
    auto const before = empty;
    BOOST_TEST(!aead::seal(key, nonce, {}, std::span(empty).first(15)));
    BOOST_TEST(!aead::open(key, nonce, {}, std::span(empty).first(15)));
    BOOST_TEST(!aead::seal(key, nonce, empty, empty));
    BOOST_TEST(!aead::open(key, std::span(empty).first<12>(), {}, empty));
    BOOST_TEST(!aead::seal(key, nonce, {}, key));
    BOOST_TEST(before == empty);
}
}  // namespace

#ifdef WITH_BITCOIN
void test_accumulator();
void test_commitments();
void test_transport();
void test_hash();
#endif

int main() {
    webcpp::test::check_block_cipher<backend>();
    webcpp::test::check_fips197<backend>();
    webcpp::test::check_fips197<crypto::backends::ctaes>();
    webcpp::test::check_stream_cipher<stream>();
    webcpp::test::check_single_use_key_authenticator<mac>();
    combined();
    combined_boundaries();
    test_cbc();
#ifdef WITH_BITCOIN
    test_hash();
    test_accumulator();
    test_commitments();
    test_transport();
#endif
    if (boost::report_errors() != 0) {
        return 1;
    }
#ifdef WITH_BITCOIN
    std::cout << "PASS Hash, MuHash3072, Merkle SHA256D64 and BIP 324\n";
#endif
    std::cout << "PASS AES-256-CBC without padding\n";
    std::cout << "PASS AES-128/192/256, ChaCha20, Poly1305 and combined ChaCha20-Poly1305\n";
    return 0;
}
