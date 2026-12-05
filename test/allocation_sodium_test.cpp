// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// On libsodium nothing allocates: from_key, seal and open of the three ChaCha20-Poly1305 AEADs and
// of the two secret boxes, ChaCha20's from_key and apply_keystream of 1 KiB, Poly1305's
// authenticate and verify of 1 KiB, a failed verification included, a failed open included;
// Ed25519's key pair, signature, verification under canonical, Ed25519ph and the conversion to
// X25519; X25519's public key and agreement, a refused one included; crypto_kx's key pairs, from a
// seed and from an X25519 key pair, and session keys, a refused peer included; RFC 8410's SPKI and
// PKCS#8 of both curves and their PEM, both ways, both key pairs' raw too, through codecs::encode
// and codecs::decode; the two boxes' from_keys, seal and open, a refused peer key and a failed open
// included; and the sealed boxes' seal and open, a failed open included, make no call of operator
// new, nor of the C library's allocator where the target lets a program count it; a control proves
// the counter moves. Each later family on libsodium adds its calls here.

#include <webcpp/crypto/authenticators/poly1305.hpp>
#include <webcpp/crypto/backends/sodium.hpp>
#include <webcpp/crypto/ciphers/chacha20.hpp>
#include <webcpp/crypto/ciphers/chacha20_poly1305.hpp>
#include <webcpp/crypto/curves/ed25519.hpp>
#include <webcpp/crypto/curves/ed25519/formats.hpp>
#include <webcpp/crypto/curves/x25519.hpp>
#include <webcpp/crypto/curves/x25519/formats.hpp>
#include <webcpp/crypto/formats.hpp>
#include <webcpp/crypto/key_exchange/kx.hpp>
#include <webcpp/crypto/public_key_encryption/box.hpp>
#include <webcpp/crypto/public_key_encryption/sealed_box.hpp>
#include <webcpp/crypto/secret_key_encryption/secretbox.hpp>
#include <webcpp/crypto/signing.hpp>
#include <webcpp/hash/algorithms.hpp>
#include <webcpp/test/exit_status.hpp>

#include "support/counting.hpp"

#include <boost/core/lightweight_test.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <span>
#include <utility>

namespace {

namespace crypto = webcpp::crypto;
namespace codecs = webcpp::codecs;

/** Makes an AEAD, seals, opens, and opens a forged message: none of it allocates. */
template <class Aead>
void expect_no_allocation() {
    std::array<std::uint8_t, Aead::key_size> key{};
    key.fill(3);
    std::array<std::uint8_t, Aead::nonce_size> const nonce{};
    std::array<std::uint8_t, 13> const associated_data{};
    std::array<std::uint8_t, 4096> data{};
    std::size_t const before = webcpp::test::allocations();
    {
        auto made = Aead::from_key(key);
        BOOST_TEST(made.has_value());
        auto const tag = made->seal(nonce, associated_data, data);
        BOOST_TEST(tag.has_value());
        BOOST_TEST(made->open(nonce, associated_data, data, *tag).has_value());
        std::array<std::uint8_t, Aead::tag_size> const forged{};
        BOOST_TEST(made->open(nonce, associated_data, data, forged).error() ==
                   crypto::error::authentication_failed);
        Aead const moved = std::move(*made);
    }
    BOOST_TEST_EQ(webcpp::test::allocations(), before);
}

/** Makes a secret box, seals, opens, and opens a forged message: none of it allocates. */
template <class Secretbox>
void expect_no_allocation_secretbox() {
    std::array<std::uint8_t, Secretbox::key_size> key{};
    key.fill(3);
    std::array<std::uint8_t, Secretbox::nonce_size> const nonce{};
    std::array<std::uint8_t, 4096> data{};
    std::size_t const before = webcpp::test::allocations();
    {
        auto made = Secretbox::from_key(key);
        BOOST_TEST(made.has_value());
        auto const tag = made->seal(nonce, data);
        BOOST_TEST(tag.has_value());
        BOOST_TEST(made->open(nonce, data, *tag).has_value());
        std::array<std::uint8_t, Secretbox::tag_size> const forged{};
        BOOST_TEST(made->open(nonce, data, forged).error() == crypto::error::authentication_failed);
        Secretbox const moved = std::move(*made);
    }
    BOOST_TEST_EQ(webcpp::test::allocations(), before);
}

/**
 * Makes and draws Ed25519 key pairs, signs, verifies strictly, refuses a forged signature,
 * signs and verifies with Ed25519ph in two pieces and under the scheme eddsa_prehashed, and
 * converts both keys to X25519: none of
 * it allocates.
 */
void expect_no_allocation_ed25519() {
    using keypair = crypto::curves::ed25519::basic_keypair<crypto::backends::sodium>;
    using prehashed_signer =
        crypto::curves::ed25519::prehashed_signer<webcpp::hash::sha2_512, crypto::backends::sodium>;
    // Strict verification on libsodium, named once: a call's commas would split a macro's
    // argument.
    auto const verify = [](auto const& signature, auto const& message, auto const& public_key) {
        return crypto::verify<crypto::backends::sodium>(crypto::signing_schemes::eddsa,
                                                        crypto::verification_policies::canonical,
                                                        signature, message, public_key);
    };
    std::array<std::uint8_t, 32> seed{};
    seed.fill(5);
    std::array<std::uint8_t, 100> const message{};
    std::size_t const before = webcpp::test::allocations();
    {
        auto made = keypair::from_secret(seed);
        BOOST_TEST(made.has_value());
        auto const drawn = keypair::generate();
        BOOST_TEST(drawn.has_value());
        auto const public_key = made->public_key();
        BOOST_TEST(public_key.has_value());
        auto const signature = made->sign(crypto::signing_schemes::eddsa, message);
        BOOST_TEST(signature.has_value());
        auto const verified = verify(*signature, message, *public_key);
        BOOST_TEST(verified.has_value());
        crypto::curves::ed25519::signature const forged{};
        BOOST_TEST(verify(forged, message, *public_key).error() ==
                   crypto::error::invalid_signature);
        auto signer = prehashed_signer::begin();
        BOOST_TEST(signer.has_value());
        BOOST_TEST(signer->update(std::span(message).first(40)).has_value());
        BOOST_TEST(signer->update(std::span(message).subspan(40)).has_value());
        auto const streamed_signature = signer->sign(*made);
        BOOST_TEST(streamed_signature.has_value());
        auto verifier = prehashed_signer::begin();
        BOOST_TEST(verifier.has_value());
        BOOST_TEST(verifier->update(message).has_value());
        BOOST_TEST(
            verifier
                ->verify(crypto::verification_policies::canonical, *streamed_signature, *public_key)
                .has_value());
        // The same signature under the scheme eddsa_prehashed, from the message's SHA-512.
        webcpp::hash::sha2_512 hasher;
        hasher.update(message.data(), message.size());
        auto const digest = hasher.result();
        auto const scheme_signature = made->sign(crypto::signing_schemes::eddsa_prehashed,
                                                 crypto::signing_schemes::prehashed{digest});
        BOOST_TEST(scheme_signature.has_value() && *scheme_signature == *streamed_signature);
        BOOST_TEST(crypto::verify<crypto::backends::sodium>(
                       crypto::signing_schemes::eddsa_prehashed,
                       crypto::verification_policies::canonical, *scheme_signature,
                       crypto::signing_schemes::prehashed{digest}, *public_key)
                       .has_value());
        auto const converted_pair = made->to_x25519();
        BOOST_TEST(converted_pair.has_value());
        auto const exported = made->secret();
        BOOST_TEST(exported.has_value());
        BOOST_TEST(public_key->to_x25519<crypto::backends::sodium>().has_value());
        keypair const moved = std::move(*made);
    }
    BOOST_TEST_EQ(webcpp::test::allocations(), before);
}

/**
 * Makes two X25519 key pairs and a peer key of low order (the all-zero point), agrees both ways,
 * and refuses that peer: none of it allocates.
 */
void expect_no_allocation_x25519() {
    using keypair = crypto::curves::x25519::basic_keypair<crypto::backends::sodium>;
    using crypto::curves::x25519::public_key;
    std::array<std::uint8_t, keypair::secret_key_size> alice_secret{};
    alice_secret.fill(7);
    std::array<std::uint8_t, keypair::secret_key_size> bob_secret{};
    bob_secret.fill(9);
    std::array<std::uint8_t, public_key::public_key_size> const low_order{};
    std::size_t const before = webcpp::test::allocations();
    {
        auto const alice = keypair::from_secret(alice_secret);
        auto const bob = keypair::from_secret(bob_secret);
        auto const weak = public_key::from_bytes(low_order);
        if (BOOST_TEST(alice.has_value()) && BOOST_TEST(bob.has_value()) &&
            BOOST_TEST(weak.has_value())) {
            auto const alice_public = alice->public_key();
            auto const bob_public = bob->public_key();
            if (BOOST_TEST(alice_public.has_value()) && BOOST_TEST(bob_public.has_value())) {
                BOOST_TEST(alice->agree(*bob_public).has_value());
                BOOST_TEST(bob->agree(*alice_public).has_value());
            }
            BOOST_TEST(alice->agree(*weak).error() == crypto::error::weak_public_key);
        }
    }
    BOOST_TEST_EQ(webcpp::test::allocations(), before);
}

/**
 * The X25519 public key of a secret key's bytes, as the boxes take it until they take typed keys.
 *
 * @param secret_bytes 32 bytes.
 * @return The public key's 32 bytes, or zeros where the key pair was not made (reported).
 */
std::array<std::uint8_t, 32> x25519_public_of(std::span<std::uint8_t const> secret_bytes) {
    auto const made =
        crypto::curves::x25519::basic_keypair<crypto::backends::sodium>::from_secret(secret_bytes);
    if (!BOOST_TEST(made.has_value())) {
        return {};
    }
    return made->public_key().value().bytes();
}

/**
 * Makes a box of each family from two key pairs, both ways, seals, opens, opens a forged
 * message, and refuses a peer key of small order (the all-zero point): none of it allocates.
 */
template <class Box>
void expect_no_allocation_box() {
    using crypto::curves::x25519::public_key;
    using keypair = crypto::curves::x25519::basic_keypair<crypto::backends::sodium>;
    std::array<std::uint8_t, 32> alice_secret{};
    alice_secret.fill(7);
    std::array<std::uint8_t, 32> bob_secret{};
    bob_secret.fill(9);
    std::array<std::uint8_t, 32> const zero_bytes{};
    std::array<std::uint8_t, Box::nonce_size> const nonce{};
    std::array<std::uint8_t, 4096> data{};
    auto const alice_public = public_key::from_bytes(x25519_public_of(alice_secret));
    auto const bob_public = public_key::from_bytes(x25519_public_of(bob_secret));
    auto const low_order = public_key::from_bytes(zero_bytes);
    BOOST_TEST(alice_public.has_value() && bob_public.has_value() && low_order.has_value());
    if (!alice_public || !bob_public || !low_order) {
        return;
    }
    std::size_t const before = webcpp::test::allocations();
    {
        auto const alice = keypair::from_secret(alice_secret);
        auto const bob = keypair::from_secret(bob_secret);
        BOOST_TEST(alice.has_value() && bob.has_value());
        auto sender = Box::from_keys(*alice, *bob_public);
        auto receiver = Box::from_keys(*bob, *alice_public);
        BOOST_TEST(sender.has_value() && receiver.has_value());
        auto const tag = sender->seal(nonce, data);
        BOOST_TEST(tag.has_value());
        BOOST_TEST(receiver->open(nonce, data, *tag).has_value());
        std::array<std::uint8_t, Box::tag_size> const forged{};
        BOOST_TEST(receiver->open(nonce, data, forged).error() ==
                   crypto::error::authentication_failed);
        BOOST_TEST(Box::from_keys(*alice, *low_order).error() == crypto::error::weak_public_key);
        Box const moved = std::move(*sender);
    }
    BOOST_TEST_EQ(webcpp::test::allocations(), before);
}

/**
 * Seals a message to a public key, which draws a key pair from libsodium's generator, opens it,
 * and opens a changed one: none of it allocates.
 */
void expect_no_allocation_sealed_box() {
    using sealed_box = crypto::public_key_encryption::basic_sealed_box<crypto::backends::sodium>;
    std::array<std::uint8_t, 32> bob_secret{};
    bob_secret.fill(11);
    std::array<std::uint8_t, 1000> const message{};
    std::array<std::uint8_t, message.size() + sealed_box::overhead> sealed{};
    std::array<std::uint8_t, message.size()> opened{};
    std::size_t const before = webcpp::test::allocations();
    {
        auto const bob =
            crypto::curves::x25519::basic_keypair<crypto::backends::sodium>::from_secret(
                bob_secret);
        BOOST_TEST(bob.has_value());
        auto const bob_public = bob->public_key();
        BOOST_TEST(bob_public.has_value());
        BOOST_TEST(sealed_box::seal(*bob_public, message, sealed).has_value());
        BOOST_TEST(sealed_box::open(*bob, sealed, opened).has_value());
        sealed[40] ^= 1U;
        BOOST_TEST(sealed_box::open(*bob, sealed, opened).error() ==
                   crypto::error::authentication_failed);
    }
    BOOST_TEST_EQ(webcpp::test::allocations(), before);
}

/**
 * Encodes and decodes, through codecs::encode and codecs::decode, an Ed25519 key pair's raw,
 * PKCS#8 and PEM and its public key's SPKI and PEM: none of it allocates.
 */
void expect_no_allocation_formats() {
    namespace ed25519 = crypto::curves::ed25519;
    namespace formats = crypto::formats;
    std::array<std::uint8_t, 32> key{};
    key.fill(11);
    std::size_t const before = webcpp::test::allocations();
    {
        using keypair = ed25519::basic_keypair<crypto::backends::sodium>;
        auto const pair = keypair::from_secret(key);
        BOOST_TEST(pair.has_value());
        auto const ed_pkcs8 = codecs::encode(formats::pkcs8, *pair);
        BOOST_TEST(ed_pkcs8.has_value() &&
                   codecs::decode<keypair>(formats::pkcs8, ed_pkcs8->view()).has_value());
        auto const ed_raw = codecs::encode(formats::raw, *pair);
        BOOST_TEST(ed_raw.has_value() &&
                   codecs::decode<keypair>(formats::raw, ed_raw->view()).has_value());
        auto const ed_text = codecs::encode(formats::pem(formats::pkcs8), *pair);
        BOOST_TEST(
            ed_text.has_value() &&
            codecs::decode<keypair>(formats::pem(formats::pkcs8), ed_text->view()).has_value());
        auto const public_key = pair->public_key();
        BOOST_TEST(public_key.has_value());
        auto const ed_spki = codecs::encode(formats::spki, *public_key);
        BOOST_TEST(ed_spki.has_value() &&
                   codecs::decode<ed25519::public_key>(formats::spki, ed_spki->view()).has_value());
        auto const ed_public_text = codecs::encode(formats::pem(formats::spki), *public_key);
        BOOST_TEST(
            ed_public_text.has_value() &&
            codecs::decode<ed25519::public_key>(formats::pem(formats::spki), ed_public_text->view())
                .has_value());
    }
    BOOST_TEST_EQ(webcpp::test::allocations(), before);
}

/**
 * Encodes and decodes, through codecs::encode and codecs::decode, an X25519 key pair's raw, PKCS#8
 * and PEM and its public key's SPKI and PEM; refuses its PKCS#8 as Ed25519's: none of it
 * allocates.
 */
void expect_no_allocation_x25519_formats() {
    namespace x25519 = crypto::curves::x25519;
    namespace formats = crypto::formats;
    using ed_keypair = crypto::curves::ed25519::basic_keypair<crypto::backends::sodium>;
    std::array<std::uint8_t, 32> key{};
    key.fill(11);
    std::size_t const before = webcpp::test::allocations();
    {
        using x_keypair = x25519::basic_keypair<crypto::backends::sodium>;
        auto const x_pair = x_keypair::from_secret(key);
        BOOST_TEST(x_pair.has_value());
        auto const pkcs8 = codecs::encode(formats::pkcs8, *x_pair);
        BOOST_TEST(pkcs8.has_value() &&
                   codecs::decode<x_keypair>(formats::pkcs8, pkcs8->view()).has_value());
        BOOST_TEST(codecs::decode<ed_keypair>(formats::pkcs8, pkcs8->view()).error() ==
                   crypto::error::invalid_encoding);
        auto const x_raw = codecs::encode(formats::raw, *x_pair);
        BOOST_TEST(x_raw.has_value() &&
                   codecs::decode<x_keypair>(formats::raw, x_raw->view()).has_value());
        auto const x_text = codecs::encode(formats::pem(formats::pkcs8), *x_pair);
        BOOST_TEST(
            x_text.has_value() &&
            codecs::decode<x_keypair>(formats::pem(formats::pkcs8), x_text->view()).has_value());
        auto const x_public = x_pair->public_key();
        BOOST_TEST(x_public.has_value());
        auto const spki = codecs::encode(formats::spki, *x_public);
        BOOST_TEST(spki.has_value() &&
                   codecs::decode<x25519::public_key>(formats::spki, spki->view()).has_value());
        auto const x_public_text = codecs::encode(formats::pem(formats::spki), *x_public);
        BOOST_TEST(
            x_public_text.has_value() &&
            codecs::decode<x25519::public_key>(formats::pem(formats::spki), x_public_text->view())
                .has_value());
    }
    BOOST_TEST_EQ(webcpp::test::allocations(), before);
}

/**
 * Makes crypto_kx key pairs from seeds and from an X25519 key pair, draws one, computes the
 * client's and the server's session keys, and refuses a peer key of low order (the all-zero
 * point): none of it allocates.
 */
void expect_no_allocation_kx() {
    using kx_keypair = crypto::key_exchange::kx_keypair<crypto::backends::sodium>;
    std::array<std::uint8_t, kx_keypair::seed_size> client_seed{};
    client_seed.fill(11);
    std::array<std::uint8_t, kx_keypair::seed_size> server_seed{};
    server_seed.fill(13);
    std::array<std::uint8_t, kx_keypair::public_key_size> const zero_bytes{};
    auto const low_order = crypto::curves::x25519::public_key::from_bytes(zero_bytes);
    BOOST_TEST(low_order.has_value());
    if (!low_order) {
        return;
    }
    std::size_t const before = webcpp::test::allocations();
    {
        auto client = kx_keypair::derive_from_seed(client_seed);
        BOOST_TEST(client.has_value());
        auto const server = kx_keypair::derive_from_seed(server_seed);
        BOOST_TEST(server.has_value());
        auto const drawn = kx_keypair::generate();
        BOOST_TEST(drawn.has_value());
        auto inner = crypto::curves::x25519::basic_keypair<crypto::backends::sodium>::from_secret(
            server_seed);
        BOOST_TEST(inner.has_value());
        auto const wrapped = kx_keypair::from_keypair(std::move(*inner));
        BOOST_TEST(wrapped.has_value());
        auto const client_public = client->public_key();
        BOOST_TEST(client_public.has_value());
        auto const server_public = server->public_key();
        BOOST_TEST(server_public.has_value());
        auto const client_keys = client->client_session_keys(*server_public);
        BOOST_TEST(client_keys.has_value());
        auto const server_keys = server->server_session_keys(*client_public);
        BOOST_TEST(server_keys.has_value());
        BOOST_TEST(client->client_session_keys(*low_order).error() ==
                   crypto::error::weak_public_key);
        kx_keypair const moved = std::move(*client);
    }
    BOOST_TEST_EQ(webcpp::test::allocations(), before);
}

/** Makes a ChaCha20 and applies its keystream to 1 KiB, both ways: none of it allocates. */
void expect_no_allocation_chacha20() {
    std::array<std::uint8_t, 32> key{};
    key.fill(3);
    std::array<std::uint8_t, 12> const nonce{};
    std::array<std::uint8_t, 1024> data{};
    std::size_t const before = webcpp::test::allocations();
    {
        auto made = crypto::ciphers::chacha20<crypto::backends::sodium>::from_key(key);
        BOOST_TEST(made.has_value());
        BOOST_TEST(made->apply_keystream(nonce, data, 1).has_value());
        BOOST_TEST(made->apply_keystream(nonce, data, 1).has_value());
        std::array<std::uint8_t, 1024> const zeroes{};
        BOOST_TEST(data == zeroes);
    }
    BOOST_TEST_EQ(webcpp::test::allocations(), before);
}

/** Authenticates 1 KiB under Poly1305 and verifies its tag and a wrong one: none of it allocates.
 */
void expect_no_allocation_poly1305() {
    using poly1305 = crypto::authenticators::poly1305<crypto::backends::sodium>;
    std::array<std::uint8_t, 32> key{};
    key.fill(3);
    std::array<std::uint8_t, 1024> message{};
    message.fill(9);
    std::array<std::uint8_t, 16> const wrong_tag{};
    std::size_t const before = webcpp::test::allocations();
    {
        auto const tag = poly1305::authenticate(key, message);
        BOOST_TEST(tag.has_value());
        if (tag) {
            BOOST_TEST(poly1305::verify(key, message, *tag).has_value());
        }
        BOOST_TEST(poly1305::verify(key, message, wrong_tag).error() ==
                   crypto::error::authentication_failed);
    }
    BOOST_TEST_EQ(webcpp::test::allocations(), before);
}

}  // namespace

int main() {
    // The control: a malloc of the C library's moves the counter where it is counted.
    std::size_t const control = webcpp::test::allocations();
    void* volatile block = std::malloc(40);
    std::free(block);
    // A constant condition: `if constexpr`, which MSVC's C4127 (an error under /W4 /WX) leaves be.
    if constexpr (webcpp::test::c_allocations_counted) {
        BOOST_TEST_EQ(webcpp::test::allocations() - control, 1U);
    } else {
        BOOST_TEST_EQ(webcpp::test::allocations() - control, 0U);
        std::printf("the C library's allocations are not counted on this target\n");
    }
    // libsodium's initialisation, the first from_key's, is counted too.
    expect_no_allocation<crypto::ciphers::chacha20_poly1305<crypto::backends::sodium>>();
    expect_no_allocation<crypto::ciphers::chacha20_poly1305_original<crypto::backends::sodium>>();
    expect_no_allocation<crypto::ciphers::xchacha20_poly1305<crypto::backends::sodium>>();
    expect_no_allocation_ed25519();
    expect_no_allocation_x25519();
    expect_no_allocation_secretbox<
        crypto::secret_key_encryption::secretbox<crypto::backends::sodium>>();
    expect_no_allocation_secretbox<
        crypto::secret_key_encryption::secretbox_xchacha20poly1305<crypto::backends::sodium>>();
    expect_no_allocation_box<crypto::public_key_encryption::basic_box<
        crypto::families::box_xsalsa20poly1305, crypto::backends::sodium>>();
    expect_no_allocation_box<crypto::public_key_encryption::basic_box<
        crypto::families::box_xchacha20poly1305, crypto::backends::sodium>>();
    expect_no_allocation_sealed_box();
    expect_no_allocation_formats();
    expect_no_allocation_x25519_formats();
    expect_no_allocation_kx();
    expect_no_allocation_chacha20();
    expect_no_allocation_poly1305();
    return webcpp::test::exit_status(boost::report_errors());
}
