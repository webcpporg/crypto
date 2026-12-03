// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// The guide's "Before and after" (design "Before and after"): the calls that replaced each
// curve's format functions, crypto::pem, the scheme tags in crypto:: and the free low-S
// functions, on real keys, each result checked; a value is encoded and decoded by codecs' verbs
// (one-verb's D1). The region `after` is what the guide shows; the two calls it names as refused
// are the message tests der_on_ed25519 and verify_secp256k1_any_s.

#include <webcpp/codecs.hpp>
#include <webcpp/crypto/backends/bearssl.hpp>
#include <webcpp/crypto/backends/secp256k1.hpp>
#include <webcpp/crypto/backends/sodium.hpp>
#include <webcpp/crypto/curves/p256.hpp>
#include <webcpp/crypto/curves/p256/formats.hpp>
#include <webcpp/crypto/curves/secp256k1.hpp>
#include <webcpp/crypto/curves/secp256k1/formats.hpp>
#include <webcpp/crypto/curves/x25519.hpp>
#include <webcpp/crypto/curves/x25519/formats.hpp>
#include <webcpp/crypto/formats.hpp>
#include <webcpp/crypto/signing.hpp>
#include <webcpp/test/exit_status.hpp>

#include <boost/core/lightweight_test.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>

namespace {

namespace crypto = webcpp::crypto;
namespace codecs = webcpp::codecs;
namespace p256 = crypto::curves::p256;
namespace secp256k1 = crypto::curves::secp256k1;
namespace x25519 = crypto::curves::x25519;
namespace formats = webcpp::crypto::formats;
namespace schemes = webcpp::crypto::signing_schemes;
namespace policies = webcpp::crypto::verification_policies;

/** 32 bytes of one value: a valid secret key on every curve here. */
std::array<std::uint8_t, 32> filled(std::uint8_t value) {
    std::array<std::uint8_t, 32> bytes{};
    bytes.fill(value);
    return bytes;
}

/**
 * The other form of a P-256 signature, r then n - s: what a peer that does not normalize sends half
 * the time, as WebCrypto may. A signature crypto made is low S, so this one is high S.
 */
p256::ecdsa_signature high_s_of(p256::ecdsa_signature const& signature) {
    // P-256's group order n, big-endian (FIPS 186-5).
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

/**
 * The high-S peer signature and its low-S form: the low one differs and is low S, and only it
 * verifies under low_s_only.
 */
void check_normalized(p256::ecdsa_signature const& high,
                      boost::system::result<p256::ecdsa_signature> const& low,
                      std::span<std::uint8_t const> message, p256::public_key const& peer_key) {
    BOOST_TEST(!high.is_low_s());
    if (!BOOST_TEST(low.has_value())) {
        return;
    }
    BOOST_TEST(*low != high);
    BOOST_TEST(low->is_low_s());
    BOOST_TEST(
        crypto::verify(schemes::ecdsa_sha256, policies::low_s_only, *low, message, peer_key));
    BOOST_TEST(
        !crypto::verify(schemes::ecdsa_sha256, policies::low_s_only, high, message, peer_key));
}

void before_and_after() {
    auto const key = p256::keypair::from_secret(filled(0x11)).value();
    auto const public_key = key.public_key().value();
    auto const p256_public_key = public_key;
    auto const peer = p256::keypair::from_secret(filled(0x22)).value();
    auto const peer_key = peer.public_key().value();
    std::array<std::uint8_t, 5> const message{'h', 'e', 'l', 'l', 'o'};
    auto const peer_signature = high_s_of(peer.sign(schemes::ecdsa_sha256, message).value());
    auto const private_text = key.encode(formats::pem(formats::pkcs8)).value();
    std::string_view const pem_text = private_text.view();
    auto const writer = secp256k1::keypair::from_secret(filled(0x33)).value();
    auto const event_id = filled(0x44);
    auto const event_signature = writer.sign(schemes::schnorr, event_id).value();
    auto const writer_key =
        codecs::encode(formats::raw(formats::xonly), writer.public_key().value());
    std::span<std::uint8_t const> const bytes = writer_key.value().view();
    auto const internal_key = writer.xonly_public_key().value();
    auto const tap_tweak = filled(0x55);
    auto const x25519_key = x25519::keypair::from_secret(filled(0x66)).value();

    // tag::after[]
    // A P-256 public key to PEM.
    auto const text = codecs::encode(formats::pem(formats::spki), public_key);  // text->view()
    auto const same_text = public_key.encode(formats::pem(formats::spki));

    // A key pair from PKCS#8 PEM.
    auto const read = codecs::decode<p256::keypair>(formats::pem(formats::pkcs8), pem_text);
    auto const same_read = p256::keypair::decode(formats::pem(formats::pkcs8), pem_text);

    // Sign, then DER; verify a WebCrypto peer's signature, whatever its S, then normalize it.
    auto const signature = key.sign(schemes::ecdsa_sha256, message);
    auto const der = codecs::encode(formats::der, *signature);
    auto const ok =
        crypto::verify(schemes::ecdsa_sha256, policies::any_s, peer_signature, message, peer_key);
    auto const low = peer_signature.low_s();

    // Refused at compile time, each with crypto's sentence: an Ed25519 signature has no DER
    // (`codecs::encode(formats::der, ed25519_signature)`), and secp256k1's ECDSA takes
    // low_s_only alone (`crypto::verify(schemes::ecdsa_sha256, policies::any_s, ...)`).

    // A Nostr key in 32 bytes, its Schnorr signature, a Taproot tweak.
    auto const nostr_key =
        codecs::decode<secp256k1::xonly_public_key>(formats::raw(formats::xonly), bytes);
    auto const valid =
        nostr_key->verify(schemes::schnorr, policies::canonical, event_signature, event_id);
    auto const output_key = internal_key.tweak_add(tap_tweak);

    // X25519 and the point forms, new.
    auto const x = codecs::encode(formats::spki, *x25519_key.public_key());
    auto const small = codecs::encode(formats::raw(formats::compressed), p256_public_key);

    // A caller that manages memory, and a token of codecs'.
    std::array<std::uint8_t, formats::max_encoded_size<formats::spki_t<>, p256::public_key>> out{};
    auto const written = codecs::encode(formats::spki, public_key, std::span(out));
    std::string pem_string;
    auto const appended = codecs::encode(formats::pem(formats::spki), public_key,
                                         codecs::tokens::append_to(pem_string));
    // end::after[]

    BOOST_TEST(text && same_text && text->view() == same_text->view());
    BOOST_TEST(text->view().starts_with("-----BEGIN PUBLIC KEY-----\n"));
    BOOST_TEST(read && same_read && read->public_key().value() == public_key &&
               same_read->public_key().value() == public_key);
    BOOST_TEST(signature && der && der->size() >= 8 && der->size() <= 72);
    BOOST_TEST(ok);
    check_normalized(peer_signature, low, message, peer_key);
    BOOST_TEST(nostr_key && *nostr_key == internal_key && valid);
    BOOST_TEST(output_key && internal_key.verify_tweak(tap_tweak, *output_key));
    BOOST_TEST(x && x->size() == 44);
    BOOST_TEST(small && small->size() == 33);
    BOOST_TEST(written && *written == 91);
    BOOST_TEST(appended && pem_string == text->view());
}

}  // namespace

int main() {
    before_and_after();
    return webcpp::test::exit_status(boost::report_errors());
}
