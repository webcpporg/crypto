// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// The browser beside native backends in one program, on Emscripten: a type names its backend, and
// the browser is never a default. A P-256 identity on WebCrypto, never extractable, and a server's
// P-256 key pair on BearSSL sign one message; their public keys cross as raw bytes
// (formats::raw), so that BearSSL verifies the browser's signature and WebCrypto BearSSL's. A
// secp256k1 key pair, which WebCrypto lacks, signs on libsecp256k1; ChaCha20-Poly1305, which
// WebCrypto lacks too, seals on its native default, and AES-256-GCM on WebCrypto. Each line
// prints the step's outcome, never a signature or a ciphertext, which differ on every run.

// tag::program[]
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

using crypto::backends::bearssl;  // native
using crypto::backends::browser;  // WebCrypto

namespace {

std::span<std::uint8_t const> bytes_of(std::string_view text) {
    // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast): a text's bytes
    return {reinterpret_cast<std::uint8_t const*>(text.data()), text.size()};
}

/**
 Signs with `key_pair` and verifies the signature on `Verifier`'s backend, the public key carried
 there as its raw bytes: whether it verified.
*/
template <class Verifier, class Keypair>
bool verified_on(Keypair const& key_pair, std::span<std::uint8_t const> message) {
    auto const signature = key_pair.sign(crypto::signing_schemes::ecdsa_sha256, message);
    auto const public_key = key_pair.public_key();
    if (!signature || !public_key) {
        return false;
    }
    // A public key crosses as its bytes; a key pair never does.
    auto const bytes = public_key->encode(formats::raw);
    auto const carried = bytes
                             ? p256::basic_public_key<Verifier>::decode(formats::raw, bytes->view())
                             : bytes.error();
    // crypto signs low S on every backend, the browser's included, so both directions verify under
    // low_s_only. A signature made outside crypto, by WebCrypto's own JavaScript, may have a high S
    // and is verified under any_s.
    return carried &&
           crypto::verify(crypto::signing_schemes::ecdsa_sha256,
                          crypto::verification_policies::low_s_only, *signature, message, *carried)
               .has_value();
}

/** Two P-256 key pairs, one on each side, and each signature verified on the other. */
bool p256_across(std::span<std::uint8_t const> message) {
    // RFC 6979 section A.2.5's key for the server: a published scalar, never a real key.
    std::array<std::uint8_t, 32> const scalar{
        0xc9, 0xaf, 0xa9, 0xd8, 0x45, 0xba, 0x75, 0x16, 0x6b, 0x5c, 0x21,
        0x57, 0x67, 0xb1, 0xd6, 0x93, 0x4e, 0x50, 0xc3, 0xdb, 0x36, 0xe8,
        0x9b, 0x12, 0x7b, 0x8a, 0x62, 0x2b, 0x12, 0x0f, 0x67, 0x21,
    };
    auto const identity = p256::basic_keypair<browser>::generate();  // never extractable
    auto const server = p256::basic_keypair<bearssl>::from_secret(scalar);
    bool const browser_signed = identity && verified_on<bearssl>(*identity, message);
    bool const bearssl_signed = server && verified_on<browser>(*server, message);
    std::printf("P-256 signed on WebCrypto, verified on BearSSL: %s\n",
                browser_signed ? "yes" : "no");
    std::printf("P-256 signed on BearSSL, verified on WebCrypto: %s\n",
                bearssl_signed ? "yes" : "no");
    return browser_signed && bearssl_signed;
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
    // Every part runs and prints its line, whatever another gave.
    bool const p256_ok = p256_across(message);
    bool const secp256k1_ok = secp256k1_native(message);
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
    return webcpp::test::exit_status(p256_ok && secp256k1_ok && chacha && gcm ? 0 : 1);
}

// end::program[]
