// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// RFC 8410's public-key formats need no backend (backend concepts, task 2.1): a program that links
// none encodes and decodes an Ed25519 and an X25519 SubjectPublicKeyInfo, RFC 8410's own Ed25519
// example to the byte; and detail::rfc8410 itself writes the prefix and the key, reads the key
// back, and leaves the key untouched when the prefix is not the format's.

#include <webcpp/codecs.hpp>
#include <webcpp/crypto/curves/ed25519.hpp>
#include <webcpp/crypto/curves/ed25519/formats.hpp>
#include <webcpp/crypto/curves/x25519.hpp>
#include <webcpp/crypto/curves/x25519/formats.hpp>
#include <webcpp/crypto/detail/rfc8410.hpp>
#include <webcpp/crypto/error.hpp>
#include <webcpp/crypto/formats.hpp>
#include <webcpp/test/exit_status.hpp>

#include <boost/core/lightweight_test.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <span>

#if defined(WEBCPP_CRYPTO_HAS_BEARSSL) || defined(WEBCPP_CRYPTO_HAS_OPENSSL) || \
    defined(WEBCPP_CRYPTO_HAS_CTAES) || defined(WEBCPP_CRYPTO_HAS_SECP256K1) || \
    defined(WEBCPP_CRYPTO_HAS_SODIUM)
#error "this program links no backend: its project must not name one"
#endif

namespace {

namespace crypto = webcpp::crypto;
namespace codecs = webcpp::codecs;
namespace formats = crypto::formats;
namespace rfc8410 = crypto::detail::rfc8410;

/** RFC 8410 section 10.1's Ed25519 public key, as its SubjectPublicKeyInfo. */
constexpr std::array<std::uint8_t, 44> ed25519_spki{
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00, 0x19, 0xbf, 0x44,
    0x09, 0x69, 0x84, 0xcd, 0xfe, 0x85, 0x41, 0xba, 0xc1, 0x67, 0xdc, 0x3b, 0x96, 0xc8, 0x50,
    0x86, 0xaa, 0x30, 0xb6, 0xb6, 0xcb, 0x0c, 0x5c, 0x38, 0xad, 0x70, 0x31, 0x66, 0xe1,
};

void ed25519_spki_without_backend() {
    auto const decoded =
        codecs::decode<crypto::curves::ed25519::public_key>(formats::spki, ed25519_spki);
    if (!BOOST_TEST(decoded.has_value())) {
        return;
    }
    BOOST_TEST(std::ranges::equal(decoded->bytes(), std::span{ed25519_spki}.last<32>()));
    auto const encoded = codecs::encode(formats::spki, *decoded);
    BOOST_TEST(encoded.has_value() && std::ranges::equal(encoded->view(), ed25519_spki));
}

void x25519_spki_without_backend() {
    std::array<std::uint8_t, 32> key_bytes{};
    for (std::size_t index = 0; index < key_bytes.size(); ++index) {
        key_bytes.at(index) = static_cast<std::uint8_t>(index + 1);
    }
    auto const key = crypto::curves::x25519::public_key::from_bytes(key_bytes);
    if (!BOOST_TEST(key.has_value())) {
        return;
    }
    auto const encoded = codecs::encode(formats::spki, *key);
    if (!BOOST_TEST(encoded.has_value())) {
        return;
    }
    BOOST_TEST_EQ(encoded->view().size(), 44U);
    BOOST_TEST(
        std::ranges::equal(encoded->view().subspan(0, 12), crypto::detail::x25519_spki_prefix));
    auto const decoded =
        codecs::decode<crypto::curves::x25519::public_key>(formats::spki, encoded->view());
    BOOST_TEST(decoded.has_value() && *decoded == *key);
}

void rfc8410_directly() {
    constexpr std::array<std::uint8_t, 3> prefix{0x01, 0x02, 0x03};
    std::array<std::uint8_t, 32> key_bytes{};
    std::ranges::fill(key_bytes, std::uint8_t{0x42});

    std::array<std::uint8_t, 35> encoding{};
    rfc8410::encode(prefix, std::span<std::uint8_t const, 32>{key_bytes},
                    std::span<std::uint8_t, 35>{encoding});
    BOOST_TEST(std::ranges::equal(std::span{encoding}.first<3>(), prefix));
    BOOST_TEST(std::ranges::equal(std::span{encoding}.last<32>(), key_bytes));

    std::array<std::uint8_t, 32> read_back{};
    BOOST_TEST(rfc8410::decode(prefix, std::span<std::uint8_t const, 35>{encoding},
                               std::span<std::uint8_t, 32>{read_back})
                   .has_value());
    BOOST_TEST(read_back == key_bytes);

    // A prefix that is not the format's: invalid_encoding, and the key is not written.
    encoding.at(1) ^= 0x80U;
    std::array<std::uint8_t, 32> untouched{};
    std::ranges::fill(untouched, std::uint8_t{0xa5});
    auto const refused = rfc8410::decode(prefix, std::span<std::uint8_t const, 35>{encoding},
                                         std::span<std::uint8_t, 32>{untouched});
    BOOST_TEST(!refused.has_value() && refused.error() == crypto::error::invalid_encoding);
    BOOST_TEST(std::ranges::all_of(untouched, [](std::uint8_t byte) { return byte == 0xa5; }));
}

}  // namespace

int main() {
    ed25519_spki_without_backend();
    x25519_spki_without_backend();
    rfc8410_directly();
    return webcpp::test::exit_status(boost::report_errors());
}
