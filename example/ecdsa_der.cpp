// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// Signs with ECDSA the way a domain library does: a sighash computed by the library, a 64-byte
// signature, its strict DER form for the wire, and the low-S rule. The same signature has a
// twin with S replaced by n - S; accepting both makes transaction ids malleable, so verifiers
// refuse the high-S twin.
// tag::program[]
#include <webcpp/crypto/curves/secp256k1.hpp>
#include <webcpp/crypto/curves/secp256k1/formats.hpp>
#include <webcpp/crypto/error.hpp>
#include <webcpp/crypto/formats.hpp>
#include <webcpp/crypto/signing.hpp>
#include <webcpp/secure/erase_secret.hpp>

#include <boost/hash2/sha2.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <span>
#include <string_view>

namespace crypto = webcpp::crypto;
namespace codecs = webcpp::codecs;
namespace secure = webcpp::secure;
namespace secp256k1 = webcpp::crypto::curves::secp256k1;

namespace {

// Prints bytes in hex after a name, 32 bytes (64 digits) to a line, the lines after the first
// indented under the first, so that a long value stays readable on a narrow page.
void print_hex(char const* name, std::span<std::uint8_t const> bytes) {
    int const indent = std::printf("%s ", name);
    for (std::size_t i = 0; i < bytes.size(); ++i) {
        if (i != 0 && i % 32 == 0) {
            std::printf("\n%*s", indent, "");
        }
        std::printf("%02x", bytes[i]);
    }
    std::printf("\n");
}

std::array<std::uint8_t, 32> sha256(std::span<std::uint8_t const> data) {
    boost::hash2::sha2_256 hash;
    hash.update(data.data(), data.size());
    auto const digest = hash.result();
    std::array<std::uint8_t, 32> out{};
    std::copy_n(digest.data(), out.size(), out.begin());
    return out;
}

// The secp256k1 group order, big-endian.
constexpr std::array<std::uint8_t, 32> order{
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFE,
    0xBA, 0xAE, 0xDC, 0xE6, 0xAF, 0x48, 0xA0, 0x3B, 0xBF, 0xD2, 0x5E, 0x8C, 0xD0, 0x36, 0x41, 0x41,
};

// n - s on 32-byte big-endian numbers, from the last byte to the first with a borrow.
std::array<std::uint8_t, 32> order_minus(std::span<std::uint8_t const, 32> s) {
    std::array<std::uint8_t, 32> out{};
    int borrow = 0;
    for (std::size_t i = out.size(); i-- > 0;) {
        int const difference = order[i] - s[i] - borrow;
        borrow = difference < 0 ? 1 : 0;
        out[i] = static_cast<std::uint8_t>(difference + (borrow * 256));
    }
    return out;
}

}  // namespace

int main() {
    // A fixed secret keeps the output the same on every run: ECDSA here is deterministic
    // (RFC 6979), so the same key and hash always give the same signature.
    std::array<std::uint8_t, 32> secret{};
    secret.fill(0x11);
    auto key = secp256k1::keypair::from_secret(secret);
    secure::erase_secret(secret);
    if (!key) {
        return 1;
    }
    auto const public_key = key->public_key();
    if (!public_key) {
        return 1;
    }

    // tag::sign[]
    // The domain library decides what is signed: here a double SHA-256 of its own preimage.
    std::string_view const preimage = "example preimage";
    auto const first = sha256(std::span<std::uint8_t const>(
        // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast)
        reinterpret_cast<std::uint8_t const*>(preimage.data()), preimage.size()));
    auto const sighash = sha256(first);
    // A digest the library computed is marked as one; ECDSA over SHA-256 signs it as given.
    auto const signature = key->sign(crypto::signing_schemes::ecdsa_sha256,
                                     crypto::signing_schemes::prehashed{sighash});
    if (!signature) {
        return 1;
    }
    // Its strict DER for the wire, at most 72 bytes, in a result that holds them.
    auto const der = codecs::encode(crypto::formats::der, *signature);
    if (!der) {
        return 1;
    }
    print_hex("der", der->view());
    // end::sign[]

    auto const parsed =
        codecs::decode<secp256k1::ecdsa_signature>(crypto::formats::der, der->view());
    if (!parsed || *parsed != *signature) {
        return 1;
    }
    std::printf("strict der round trip ok\n");
    if (!signature->is_low_s() ||
        !crypto::verify(crypto::signing_schemes::ecdsa_sha256,
                        crypto::verification_policies::low_s_only, *signature,
                        crypto::signing_schemes::prehashed{sighash}, *public_key)) {
        return 1;
    }
    std::printf("verified\n");

    // tag::normalize[]
    // The high-S twin: same r, s replaced by n - s, as a signature from elsewhere arrives.
    auto high_bytes = signature->bytes();
    auto const flipped = order_minus(std::span<std::uint8_t const, 64>(high_bytes).last<32>());
    std::ranges::copy(flipped, high_bytes.begin() + 32);
    auto const received = secp256k1::ecdsa_signature::from_bytes(high_bytes);
    if (!received) {
        return 1;
    }
    auto const& high = *received;
    auto const refused = crypto::verify(crypto::signing_schemes::ecdsa_sha256,
                                        crypto::verification_policies::low_s_only, high,
                                        crypto::signing_schemes::prehashed{sighash}, *public_key);
    if (refused || refused.error() != crypto::error::invalid_signature) {
        return 1;
    }
    std::printf("high-S refused: invalid_signature\n");
    // A signature from elsewhere can be brought to the low-S form before it is checked.
    auto const normalized = high.low_s();
    if (high.is_low_s() || !normalized || *normalized != *signature ||
        !crypto::verify(crypto::signing_schemes::ecdsa_sha256,
                        crypto::verification_policies::low_s_only, *normalized,
                        crypto::signing_schemes::prehashed{sighash}, *public_key)) {
        return 1;
    }
    std::printf("normalized to low-S: verified\n");
    // end::normalize[]
    return 0;
}

// end::program[]
