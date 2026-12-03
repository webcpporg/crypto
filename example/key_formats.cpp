// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// Reads RFC 8410's Ed25519 private key in PEM (section 10.3), as OpenSSL or WebCrypto export it,
// with crypto::decode, writes its public key as PEM with crypto::encode, which is the RFC's
// section 10.1 to the character, and signs with it; writes an X25519 key pair's public key the
// same way, with its member encode; and refuses the RFC's version 2 of the private key, which
// carries the public key too. Prints the PEM texts and each verdict.
//
// tag::program[]
#include <webcpp/codecs.hpp>
#include <webcpp/crypto/curves/ed25519.hpp>
#include <webcpp/crypto/curves/ed25519/formats.hpp>
#include <webcpp/crypto/curves/x25519.hpp>
#include <webcpp/crypto/curves/x25519/formats.hpp>
#include <webcpp/crypto/formats.hpp>
#include <webcpp/crypto/signing.hpp>

#include <array>
#include <cstdint>
#include <cstdio>
#include <string_view>

namespace codecs = webcpp::codecs;
namespace crypto = webcpp::crypto;
namespace formats = webcpp::crypto::formats;
namespace ed25519 = webcpp::crypto::curves::ed25519;
namespace x25519 = webcpp::crypto::curves::x25519;

namespace {

// RFC 8410 section 10.3's private key: published, never a real key.
constexpr std::string_view private_pem =
    "-----BEGIN PRIVATE KEY-----\n"
    "MC4CAQAwBQYDK2VwBCIEINTuctv5E1hK1bbY8fdp+K06/nwoy/HU++CXqI9EdVhC\n"
    "-----END PRIVATE KEY-----\n";

// The same key pair in RFC 5958's version 2, with an attribute and the public key.
constexpr std::string_view version2_pem =
    "-----BEGIN PRIVATE KEY-----\n"
    "MHICAQEwBQYDK2VwBCIEINTuctv5E1hK1bbY8fdp+K06/nwoy/HU++CXqI9EdVhC\n"
    "oB8wHQYKKoZIhvcNAQkJFDEPDA1DdXJkbGUgQ2hhaXJzgSEAGb9ECWmEzf6FQbrB\n"
    "Z9w7lshQhqowtrbLDFw4rXAxZuE=\n"
    "-----END PRIVATE KEY-----\n";

// An Ed25519 key pair from PEM, its public key back to PEM, and a signature.
bool ed25519_from_pem() {
    // Decoded in place: the PKCS#8 that holds the seed is wiped once the key pair is made.
    auto const pair = crypto::decode<ed25519::keypair>(formats::pem(formats::pkcs8), private_pem);
    if (!pair) {
        return false;
    }
    auto const public_key = pair->public_key();
    if (!public_key) {
        return false;
    }
    auto const text = crypto::encode(formats::pem(formats::spki), *public_key);
    if (!text) {
        return false;
    }
    std::printf("%.*s", static_cast<int>(text->view().size()), text->view().data());
    std::array<std::uint8_t, 5> const message{'h', 'e', 'l', 'l', 'o'};
    auto const signature = pair->sign(crypto::signing_schemes::eddsa, message);
    return signature &&
           crypto::verify(crypto::signing_schemes::eddsa, crypto::verification_policies::canonical,
                          *signature, message, *public_key);
}

// An X25519 public key of RFC 7748's Alice, as SPKI in PEM.
bool x25519_to_pem() {
    std::array<std::uint8_t, 32> const alice_secret{
        0x77, 0x07, 0x6d, 0x0a, 0x73, 0x18, 0xa5, 0x7d, 0x3c, 0x16, 0xc1,
        0x72, 0x51, 0xb2, 0x66, 0x45, 0xdf, 0x4c, 0x2f, 0x87, 0xeb, 0xc0,
        0x99, 0x2a, 0xb1, 0x77, 0xfb, 0xa5, 0x1d, 0xb9, 0x2c, 0x2a,
    };
    auto const alice = x25519::keypair::from_secret(alice_secret);
    if (!alice) {
        return false;
    }
    auto const public_key = alice->public_key();
    if (!public_key) {
        return false;
    }
    auto const text = public_key->encode(formats::pem(formats::spki));
    if (!text) {
        return false;
    }
    std::printf("%.*s", static_cast<int>(text->view().size()), text->view().data());
    return true;
}

// Version 2 is refused: strict decoding takes one form, and its PKCS#8 is longer than version 1's,
// past the format's decode bound, so codecs refuses it before the value codec reads it.
bool version2_refused() {
    auto const pair = crypto::decode<ed25519::keypair>(formats::pem(formats::pkcs8), version2_pem);
    if (!pair && pair.error() == codecs::error::input_too_long) {
        std::printf("version 2 refused: input_too_long\n");
        return true;
    }
    return false;
}

}  // namespace

int main() {
    if (!ed25519_from_pem() || !x25519_to_pem() || !version2_refused()) {
        std::printf("failed\n");
        return 1;
    }
    std::printf("signed and verified\n");
    return 0;
}

// end::program[]
