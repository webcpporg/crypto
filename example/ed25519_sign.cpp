// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// Signs RFC 8032's second Ed25519 test with a key pair made from its seed and verifies the
// signature with the public key alone, `key.sign(crypto::signing_schemes::eddsa, message)` and
// `crypto::verify(crypto::signing_schemes::eddsa, crypto::verification_policies::canonical,
// signature, message, public_key)`; then signs the message "abc" given in two pieces with
// Ed25519ph's streaming signer, `curves::ed25519::prehashed_signer`, as RFC 8032's Ed25519ph test
// does, and verifies it with `verify(crypto::verification_policies::canonical, signature,
// public_key)`; then signs the message's SHA-512, a digest the program has, under the scheme
// `crypto::signing_schemes::eddsa_prehashed`, which gives the same signature, and verifies it with
// `crypto::verify(crypto::signing_schemes::eddsa_prehashed,
// crypto::verification_policies::canonical, signature, crypto::signing_schemes::prehashed{digest},
// public_key)`. Prints each key and signature in hex, and whether the two Ed25519ph signatures are
// equal.
//
// tag::program[]
#include <webcpp/crypto/curves/ed25519.hpp>
#include <webcpp/crypto/signing.hpp>

#include <webcpp/hash/algorithms.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <span>

namespace crypto = webcpp::crypto;
namespace ed25519 = webcpp::crypto::curves::ed25519;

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

// Ed25519: one message in one call.
bool sign_whole() {
    // RFC 8032 section 7.1, TEST 2: a published seed, never a real key; a program draws its
    // own with keypair::generate().
    std::array<std::uint8_t, 32> const seed{
        0x4c, 0xcd, 0x08, 0x9b, 0x28, 0xff, 0x96, 0xda, 0x9d, 0xb6, 0xc3,
        0x46, 0xec, 0x11, 0x4e, 0x0f, 0x5b, 0x8a, 0x31, 0x9f, 0x35, 0xab,
        0xa6, 0x24, 0xda, 0x8c, 0xf6, 0xed, 0x4f, 0xb8, 0xa6, 0xfb,
    };
    std::array<std::uint8_t, 1> const message{0x72};
    auto const key = ed25519::keypair::from_secret(seed);
    if (!key) {
        return false;
    }
    auto const public_key = key->public_key();
    auto const signature = key->sign(crypto::signing_schemes::eddsa, message);
    if (!public_key || !signature) {
        return false;
    }
    print_hex("public key", public_key->bytes());
    print_hex("signature ", signature->bytes());
    // The verifier holds the public key, the message and the signature; nothing secret.
    return crypto::verify(crypto::signing_schemes::eddsa, crypto::verification_policies::canonical,
                          *signature, message, *public_key)
        .has_value();
}

// Ed25519ph: the message given in pieces, as a large file is read, signed once at the end,
// over SHA-512, the hash RFC 8032 fixes; then the same message's SHA-512 signed under the scheme
// crypto::signing_schemes::eddsa_prehashed, as a program that has the digest already signs it.
bool sign_in_pieces() {
    std::array<std::uint8_t, 32> const seed{
        0x83, 0x3f, 0xe6, 0x24, 0x09, 0x23, 0x7b, 0x9d, 0x62, 0xec, 0x77,
        0x58, 0x75, 0x20, 0x91, 0x1e, 0x9a, 0x75, 0x9c, 0xec, 0x1d, 0x19,
        0x75, 0x5b, 0x7d, 0xa9, 0x01, 0xb9, 0x6d, 0xca, 0x3d, 0x42,
    };
    std::array<std::uint8_t, 1> const first{'a'};
    std::array<std::uint8_t, 2> const second{'b', 'c'};
    using signer = ed25519::prehashed_signer<webcpp::hash::sha2_512>;
    auto const key = ed25519::keypair::from_secret(seed);
    auto signing = signer::begin();
    if (!key || !signing || !signing->update(first) || !signing->update(second)) {
        return false;
    }
    auto const public_key = key->public_key();
    auto const signature = signing->sign(*key);
    if (!public_key || !signature) {
        return false;
    }
    print_hex("public key", public_key->bytes());
    print_hex("signature ", signature->bytes());
    auto verifying = signer::begin();
    if (!verifying || !verifying->update(first) || !verifying->update(second) ||
        !verifying->verify(crypto::verification_policies::canonical, *signature, *public_key)) {
        return false;
    }

    // The digest the signer hashed inside, computed here: the scheme signs it into the same
    // signature, which crypto::verify checks under the same scheme.
    webcpp::hash::sha2_512 hasher;
    hasher.update(first.data(), first.size());
    hasher.update(second.data(), second.size());
    auto const digest = hasher.result();
    auto const from_digest = key->sign(crypto::signing_schemes::eddsa_prehashed,
                                       crypto::signing_schemes::prehashed{digest});
    if (!from_digest) {
        return false;
    }
    std::printf("eddsa_prehashed gives the same signature: %s\n",
                *from_digest == *signature ? "yes" : "no");
    return *from_digest == *signature &&
           crypto::verify(crypto::signing_schemes::eddsa_prehashed,
                          crypto::verification_policies::canonical, *from_digest,
                          crypto::signing_schemes::prehashed{digest}, *public_key)
               .has_value();
}

}  // namespace

int main() {
    if (!sign_whole() || !sign_in_pieces()) {
        std::printf("failed\n");
        return 1;
    }
    std::printf("verified\n");
    return 0;
}

// end::program[]
