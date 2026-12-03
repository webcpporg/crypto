// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// A server registers a device's P-256 public key, uploaded as PEM text, as a browser's WebCrypto
// exports it; it stores the one SPKI crypto writes back, and later verifies what the device signs
// under any_s, WebCrypto's policy, its high-S form too. The device is played here by a key pair of
// crypto's own. A compressed SPKI of the same key reads as the same key, though its bytes differ.
//
// tag::program[]
#include <webcpp/crypto/curves/p256.hpp>
#include <webcpp/crypto/curves/p256/formats.hpp>
#include <webcpp/crypto/formats.hpp>
#include <webcpp/crypto/signing.hpp>

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstdio>
#include <span>
#include <string_view>

namespace crypto = webcpp::crypto;
namespace codecs = webcpp::codecs;
namespace formats = webcpp::crypto::formats;
namespace p256 = webcpp::crypto::curves::p256;

namespace {

std::span<std::uint8_t const> bytes_of(std::string_view text) {
    return {reinterpret_cast<std::uint8_t const*>(text.data()), text.size()};
}

// The signature's other form, r then n - s, as a peer that does not normalize may send it.
p256::ecdsa_signature other_form(p256::ecdsa_signature const& signature) {
    constexpr std::array<std::uint8_t, 32> order{
        0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17,
        0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63, 0x25, 0x51,
    };
    auto bytes = signature.bytes();
    int borrow = 0;
    for (std::size_t index = 32; index-- > 0;) {
        int const difference = int{order[index]} - int{bytes[32 + index]} - borrow;
        borrow = difference < 0 ? 1 : 0;
        bytes[32 + index] = static_cast<std::uint8_t>(difference + (borrow * 256));
    }
    return p256::ecdsa_signature::from_bytes(bytes).value();
}

}  // namespace

int main() {
    std::array<std::uint8_t, 32> device_scalar{};
    device_scalar.fill(0x42);
    auto const device = p256::keypair::from_secret(device_scalar);
    auto const device_key = device ? device->public_key() : device.error();
    auto const uploaded =
        device_key ? codecs::encode(formats::pem(formats::spki), *device_key) : device_key.error();
    if (!uploaded) {
        std::printf("failed\n");
        return 1;
    }

    // tag::register[]
    // The server reads the uploaded text: P-256's SPKI, and a point of the curve, or an error.
    auto const registered =
        codecs::decode<p256::public_key>(formats::pem(formats::spki), uploaded->view());
    // It stores the one encoding crypto writes, 91 bytes, not the text it was sent.
    auto const stored =
        registered ? codecs::encode(formats::spki, *registered) : registered.error();
    // end::register[]
    if (!stored) {
        std::printf("failed\n");
        return 1;
    }
    std::printf("registered: %zu bytes of SPKI stored\n", stored->size());

    // tag::verify[]
    // Later, the device signs a challenge; WebCrypto's signatures may be high S, so the server
    // verifies under any_s, and either form verifies.
    auto const challenge = bytes_of("challenge 7f3a");
    auto const signature = device->sign(crypto::signing_schemes::ecdsa_sha256, challenge);
    auto const key = codecs::decode<p256::public_key>(formats::spki, stored->view());
    bool const low_form =
        signature && key &&
        crypto::verify(crypto::signing_schemes::ecdsa_sha256, crypto::verification_policies::any_s,
                       *signature, challenge, *key);
    bool const high_form =
        signature && key &&
        crypto::verify(crypto::signing_schemes::ecdsa_sha256, crypto::verification_policies::any_s,
                       other_form(*signature), challenge, *key);
    // end::verify[]
    std::printf("challenge verified under any_s: low S %s, high S %s\n", low_form ? "yes" : "no",
                high_form ? "yes" : "no");

    // The same key as a compressed SPKI: other bytes, the same key once decoded.
    auto const compressed = codecs::encode(formats::spki(formats::compressed), *registered);
    auto const read_back = compressed
                               ? codecs::decode<p256::public_key>(formats::spki, compressed->view())
                               : compressed.error();
    bool const same_bytes = compressed && std::ranges::equal(compressed->view(), stored->view());
    std::printf("compressed SPKI: %zu bytes, the same bytes: %s, the same key: %s\n",
                compressed ? compressed->size() : 0, same_bytes ? "yes" : "no",
                read_back && *read_back == *registered ? "yes" : "no");
    return low_form && high_form && !same_bytes ? 0 : 1;
}

// end::program[]
