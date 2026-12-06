// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// The browser beside native backends in one program (design D12), on Emscripten: a type names its
// backend, and the browser is never a default. A P-256 identity on WebCrypto, never extractable,
// and a server's P-256 key pair on BearSSL sign one message; their public keys cross as raw bytes
// (formats::raw), so that BearSSL verifies the browser's signature and WebCrypto BearSSL's. A
// secp256k1 key pair, which WebCrypto lacks, signs on libsecp256k1; ChaCha20-Poly1305, which
// WebCrypto lacks too, seals on its native default, and AES-256-GCM on WebCrypto. Each line
// prints the step's outcome, never a signature or a ciphertext, which differ on every run.

#include <webcpp/crypto/backends/bearssl.hpp>
#include <webcpp/crypto/backends/browser.hpp>
#include <webcpp/crypto/ciphers/aes.hpp>
#include <webcpp/crypto/ciphers/chacha20_poly1305.hpp>
#include <webcpp/crypto/ciphers/gcm.hpp>
#include <webcpp/crypto/curves/p256.hpp>
#include <webcpp/crypto/curves/p256/formats.hpp>
#include <webcpp/crypto/curves/secp256k1.hpp>
#include <webcpp/crypto/formats.hpp>
#include <webcpp/crypto/signing.hpp>
#include <webcpp/test/exit_status.hpp>

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstdio>
#include <span>
#include <string_view>

namespace crypto = webcpp::crypto;
namespace formats = webcpp::crypto::formats;
namespace p256 = webcpp::crypto::curves::p256;
namespace secp256k1 = webcpp::crypto::curves::secp256k1;

// tag::program[]
using crypto::backends::bearssl;  // native
using crypto::backends::browser;  // WebCrypto

namespace {

std::span<std::uint8_t const> bytes_of(std::string_view text) {
    // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast): a text's bytes
    return {reinterpret_cast<std::uint8_t const*>(text.data()), text.size()};
}

/** Two P-256 key pairs, one on each side, and each signature verified on the other. */
bool p256_across(std::span<std::uint8_t const> message) {
    // RFC 6979 section A.2.5's key for the server: a published scalar, never a real key.
    std::array<std::uint8_t, 32> const scalar{
        0xc9, 0xaf, 0xa9, 0xd8, 0x45, 0xba, 0x75, 0x16, 0x6b, 0x5c, 0x21,
        0x57, 0x67, 0xb1, 0xd6, 0x93, 0x4e, 0x50, 0xc3, 0xdb, 0x36, 0xe8,
        0x9b, 0x12, 0x7b, 0x8a, 0x62, 0x2b, 0x12, 0x0f, 0x67, 0x21,
    };
    auto const identity = p256::basic_keypair<browser>::generate();
    auto const server = p256::basic_keypair<bearssl>::from_secret(scalar);
    if (!identity || !server) {
        return false;
    }
    auto const by_identity = identity->sign(crypto::signing_schemes::ecdsa_sha256, message);
    auto const by_server = server->sign(crypto::signing_schemes::ecdsa_sha256, message);
    auto const identity_key = identity->public_key();
    auto const server_key = server->public_key();
    if (!by_identity || !by_server || !identity_key || !server_key) {
        return false;
    }
    // A public key crosses as its bytes; a key pair never does.
    auto const identity_bytes = identity_key->encode(formats::raw);
    auto const server_bytes = server_key->encode(formats::raw);
    if (!identity_bytes || !server_bytes) {
        return false;
    }
    auto const identity_on_bearssl =
        p256::basic_public_key<bearssl>::decode(formats::raw, identity_bytes->view());
    auto const server_on_browser =
        p256::basic_public_key<browser>::decode(formats::raw, server_bytes->view());
    if (!identity_on_bearssl || !server_on_browser) {
        return false;
    }
    // WebCrypto's signatures may have a high S: verified under any_s. BearSSL signs low S.
    bool const browser_verified =
        crypto::verify(crypto::signing_schemes::ecdsa_sha256, crypto::verification_policies::any_s,
                       *by_identity, message, *identity_on_bearssl)
            .has_value();
    bool const bearssl_verified = crypto::verify(crypto::signing_schemes::ecdsa_sha256,
                                                 crypto::verification_policies::low_s_only,
                                                 *by_server, message, *server_on_browser)
                                      .has_value();
    std::printf("P-256 signed on WebCrypto, verified on BearSSL: %s\n",
                browser_verified ? "yes" : "no");
    std::printf("P-256 signed on BearSSL, verified on WebCrypto: %s\n",
                bearssl_verified ? "yes" : "no");
    return browser_verified && bearssl_verified;
}

/** A secp256k1 key pair, libsecp256k1's: WebCrypto has no secp256k1. */
bool secp256k1_native(std::span<std::uint8_t const> message) {
    // BIP340's first test vector key, public on purpose.
    std::array<std::uint8_t, 32> secret{};
    secret.back() = 3;
    std::array<std::uint8_t, 32> const aux{};
    auto const wallet = secp256k1::keypair::from_secret(secret);
    auto const public_key = wallet ? wallet->public_key() : wallet.error();
    auto const signature =
        wallet ? wallet->sign(crypto::signing_schemes::schnorr, message, aux) : wallet.error();
    bool const verified =
        public_key && signature &&
        crypto::verify(crypto::signing_schemes::schnorr, crypto::verification_policies::canonical,
                       *signature, message, *public_key)
            .has_value();
    std::printf("secp256k1 signed and verified on libsecp256k1: %s\n", verified ? "yes" : "no");
    return verified;
}

/** Seals a record with `Cipher` and opens it again: whether the record came back. */
template <class Cipher>
bool sealed_and_opened(std::span<std::uint8_t const> record) {
    // Fixed key and nonce for the example only: a real key is drawn or agreed, and a nonce never
    // repeats under one key.
    std::array<std::uint8_t, 32> key{};
    key.fill(0x42);
    std::array<std::uint8_t, 12> const nonce{1};
    std::array<std::uint8_t, 4> const header{'r', 'e', 'c', '1'};
    auto cipher = Cipher::from_key(key);
    if (!cipher) {
        return false;
    }
    std::array<std::uint8_t, 64> data{};
    auto const sealed = std::span(data).first(record.size());
    std::ranges::copy(record, sealed.begin());
    auto const tag = cipher->seal(nonce, header, sealed);
    if (!tag || std::ranges::equal(sealed, record)) {
        return false;
    }
    return cipher->open(nonce, header, sealed, *tag) && std::ranges::equal(sealed, record);
}

}  // namespace

int main() {
    auto const message = bytes_of("sign in, 2026-12-06");
    bool const signed_ok = p256_across(message) && secp256k1_native(message);
    auto const record = bytes_of("a record of the page");
    // ChaCha20-Poly1305 on its native default: WebCrypto has none.
    bool const chacha = sealed_and_opened<crypto::ciphers::chacha20_poly1305<>>(record);
    std::printf("ChaCha20-Poly1305 sealed and opened on its native default: %s\n",
                chacha ? "yes" : "no");
    bool const gcm =
        sealed_and_opened<crypto::ciphers::gcm<crypto::ciphers::aes256<browser>>>(record);
    std::printf("AES-256-GCM sealed and opened on WebCrypto: %s\n", gcm ? "yes" : "no");
    // Under Asyncify a main that suspended loses the value it returns: the status goes through
    // webcpp's node support, as asio's examples end (asio's "The exit status").
    return webcpp::test::exit_status(signed_ok && chacha && gcm ? 0 : 1);
}

// end::program[]
