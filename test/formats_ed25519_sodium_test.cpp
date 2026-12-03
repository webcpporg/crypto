// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// Ed25519's formats on libsodium (design D4, D11, D30): RFC 8410's own key pair (sections 10.1 and
// 10.3), its private PEM decoded through crypto::decode, whose public key encodes to the RFC's
// public PEM, both encoded again to the same text; both bounds of every pair; every form of every
// pair (support/format_checks.hpp: crypto::encode, codecs::encode, the members, the span form,
// codecs' token, a short span refused untouched), no heap, strictness, the secret results; a key
// pair's raw, its secret() and from_secret; Wycheproof's EdDSA public keys through raw, spki and
// pem(spki); round trips of random key pairs; a PEM with CRLF lines and without its final line
// feed decoded, and one with text before BEGIN refused (Review Focus 1); a moved-from key pair
// refused by every private format with nothing written (Review Focus 3); each pair's largest
// valid input, exactly its decode bound, decoded on every path and one byte more codecs'
// input_too_long (one-verb's R9); RFC 8410's private PEM through codecs::decode with no heap, its
// 48-byte intermediate wiped; and every malformed DER refused: the other curve's OID, a trailing
// byte, a length in long form, each byte of a prefix changed with invalid_encoding, PKCS#8 version
// 2 with the public key (30 51, 83 bytes, and RFC 8410's of 116 with an attribute), past the
// PKCS#8's decode bound, with codecs' input_too_long, directly and through PEM. The armor's own
// faults are codecs' (formats_pem_test pins crypto's pem over it); X25519's formats are
// formats_x25519_sodium_test's.

#include <webcpp/codecs.hpp>
#include <webcpp/crypto/backends/sodium.hpp>
#include <webcpp/crypto/curves/ed25519.hpp>
#include <webcpp/crypto/curves/ed25519/formats.hpp>
#include <webcpp/crypto/curves/x25519.hpp>
#include <webcpp/crypto/curves/x25519/formats.hpp>
#include <webcpp/crypto/error.hpp>
#include <webcpp/crypto/formats.hpp>
#include <webcpp/crypto/signing.hpp>
#include <webcpp/test/exit_status.hpp>

#include "support/format_checks.hpp"
#include "support/hex.hpp"
#include "support/rfc8410_formats.hpp"
#include "support/test_data.hpp"
#include "support/wycheproof_file.hpp"

#include <boost/core/lightweight_test.hpp>
#include <boost/json.hpp>
#include <boost/system/error_code.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <span>
#include <string>
#include <string_view>
#include <type_traits>
#include <utility>
#include <vector>

namespace crypto = webcpp::crypto;
namespace codecs = webcpp::codecs;
namespace formats = webcpp::crypto::formats;
namespace ed25519 = webcpp::crypto::curves::ed25519;
namespace x25519 = webcpp::crypto::curves::x25519;
namespace test = webcpp::test;

namespace {

using crypto::test::bytes_of;
using crypto::test::encoded_bytes;

// RFC 8410 section 10.1: an Ed25519 public key's SPKI, in PEM.
constexpr std::string_view rfc8410_public =
    "-----BEGIN PUBLIC KEY-----\n"
    "MCowBQYDK2VwAyEAGb9ECWmEzf6FQbrBZ9w7lshQhqowtrbLDFw4rXAxZuE=\n"
    "-----END PUBLIC KEY-----\n";
// RFC 8410 section 10.3: the PKCS#8 of the same key pair, version 1, the seed alone.
constexpr std::string_view rfc8410_private =
    "-----BEGIN PRIVATE KEY-----\n"
    "MC4CAQAwBQYDK2VwBCIEINTuctv5E1hK1bbY8fdp+K06/nwoy/HU++CXqI9EdVhC\n"
    "-----END PRIVATE KEY-----\n";
// RFC 8410 section 10.3: the same key pair's PKCS#8 version 2, with an attribute and the public
// key, which a strict decoder refuses (design D30, "Deferred: PKCS#8 v2").
constexpr std::string_view rfc8410_private_v2 =
    "-----BEGIN PRIVATE KEY-----\n"
    "MHICAQEwBQYDK2VwBCIEINTuctv5E1hK1bbY8fdp+K06/nwoy/HU++CXqI9EdVhC\n"
    "oB8wHQYKKoZIhvcNAQkJFDEPDA1DdXJkbGUgQ2hhaXJzgSEAGb9ECWmEzf6FQbrB\n"
    "Z9w7lshQhqowtrbLDFw4rXAxZuE=\n"
    "-----END PRIVATE KEY-----\n";
// The seed and the public key of RFC 8410's key pair.
constexpr std::string_view rfc8410_seed =
    "d4ee72dbf913584ad5b6d8f1f769f8ad3afe7c28cbf1d4fbe097a88f44755842";
constexpr std::string_view rfc8410_public_key =
    "19bf44096984cdfe8541bac167dc3b96c85086aa30b6b6cb0c5c38ad703166e1";

/** The DER of a PEM text, through codecs' armor, or empty on a refusal (checked by the caller). */
std::vector<std::uint8_t> der_of(std::string_view label, std::string_view text) {
    auto const der = codecs::decode(codecs::formats::armor(label), text);
    if (!BOOST_TEST(der.has_value())) {
        return {};
    }
    return {der->begin(), der->end()};
}

/**
 * RFC 8410's key pair: its private PEM decoded, whose seed and public key are the RFC's; the
 * public key encodes to section 10.1's PEM to the character; both PEM texts, and their DER, encode
 * again byte for byte; section 10.3's version 2 is refused.
 */
void rfc8410_keys() {
    auto const key_pair =
        crypto::decode<ed25519::keypair>(formats::pem(formats::pkcs8), rfc8410_private);
    if (!BOOST_TEST(key_pair.has_value())) {
        return;
    }
    auto const seed = key_pair->secret();
    BOOST_TEST(seed.has_value() && bytes_of(seed->bytes()) == test::from_hex(rfc8410_seed));
    auto const public_key = key_pair->public_key();
    if (!BOOST_TEST(public_key.has_value())) {
        return;
    }
    BOOST_TEST(bytes_of(public_key->bytes()) == test::from_hex(rfc8410_public_key));
    auto const public_pem = crypto::encode(formats::pem(formats::spki), *public_key);
    BOOST_TEST(public_pem.has_value() && public_pem->view() == rfc8410_public);
    auto const private_pem = crypto::encode(formats::pem(formats::pkcs8), *key_pair);
    BOOST_TEST(private_pem.has_value() && private_pem->view() == rfc8410_private);

    // The public PEM decodes to the same key, and the DER of each encodes to the RFC's.
    auto const decoded_public =
        crypto::decode<ed25519::public_key>(formats::pem(formats::spki), rfc8410_public);
    BOOST_TEST(decoded_public.has_value() && *decoded_public == *public_key);
    auto const spki = crypto::encode(formats::spki, *public_key);
    BOOST_TEST(spki.has_value() && bytes_of(spki->view()) == der_of("PUBLIC KEY", rfc8410_public));
    auto const pkcs8 = crypto::encode(formats::pkcs8, *key_pair);
    BOOST_TEST(pkcs8.has_value() &&
               bytes_of(pkcs8->view()) == der_of("PRIVATE KEY", rfc8410_private));

    // Section 10.3's version 2, with an attribute and the public key: 116 bytes of DER, past
    // the decode bound, codecs' input_too_long in PEM and as DER.
    auto const version2 =
        crypto::decode<ed25519::keypair>(formats::pem(formats::pkcs8), rfc8410_private_v2);
    BOOST_TEST(!version2.has_value() && version2.error() == codecs::error::input_too_long);
    auto const version2_codecs =
        codecs::decode<ed25519::keypair>(formats::pem(formats::pkcs8), rfc8410_private_v2);
    BOOST_TEST(!version2_codecs.has_value() &&
               version2_codecs.error() == codecs::error::input_too_long);
    auto const version2_der = der_of("PRIVATE KEY", rfc8410_private_v2);
    BOOST_TEST_EQ(version2_der.size(), 116U);
    crypto::test::check_refused<ed25519::keypair>(
        formats::pkcs8, version2_der, codecs::error::input_too_long, "RFC 8410's version 2");
}

/**
 * Both bounds of every pair, through formats::max_encoded_size and formats::max_decode_input_size
 * (owner decision 23): equal today; the deferred PKCS#8 version 2 would make pkcs8's decode bound
 * 83. The PEM results' capacity is codecs' bound of the armor over every label, their exact size
 * RFC 7468's (design D4).
 */
void bounds() {
    using ed25519::public_key;
    using ed25519::signature;
    using key_pair = ed25519::keypair;
    static_assert(formats::max_encoded_size<formats::raw_t<>, public_key> == 32);
    static_assert(formats::max_decode_input_size<formats::raw_t<>, public_key> == 32);
    static_assert(formats::max_encoded_size<formats::spki_t<>, public_key> == 44);
    static_assert(formats::max_decode_input_size<formats::spki_t<>, public_key> == 44);
    static_assert(formats::max_encoded_size<formats::raw_t<>, key_pair> == 32);
    static_assert(formats::max_decode_input_size<formats::raw_t<>, key_pair> == 32);
    static_assert(formats::max_encoded_size<formats::pkcs8_t, key_pair> == 48);
    static_assert(formats::max_decode_input_size<formats::pkcs8_t, key_pair> == 48);
    static_assert(formats::max_encoded_size<formats::raw_t<>, signature> == 64);
    static_assert(formats::max_decode_input_size<formats::raw_t<>, signature> == 64);
    static_assert(formats::max_encoded_size<formats::pem_t<formats::spki_t<>>, public_key> == 221);
    static_assert(formats::max_encoded_size<formats::pem_t<formats::pkcs8_t>, key_pair> == 225);

    // The results: public bytes and text, secret bytes and text.
    using spki_result = decltype(crypto::encode(formats::spki, std::declval<public_key>()));
    static_assert(std::is_same_v<spki_result, codecs::result<codecs::bytes<44>>>);
    using public_pem_result =
        decltype(crypto::encode(formats::pem(formats::spki), std::declval<public_key>()));
    static_assert(std::is_same_v<public_pem_result, codecs::result<codecs::text<221>>>);
    using raw_result = decltype(crypto::encode(formats::raw, std::declval<key_pair>()));
    static_assert(std::is_same_v<raw_result, codecs::result<codecs::secret_bytes<32>>>);
    using pkcs8_result = decltype(crypto::encode(formats::pkcs8, std::declval<key_pair>()));
    static_assert(std::is_same_v<pkcs8_result, codecs::result<codecs::secret_bytes<48>>>);
    using private_pem_result =
        decltype(crypto::encode(formats::pem(formats::pkcs8), std::declval<key_pair>()));
    static_assert(std::is_same_v<private_pem_result, codecs::result<codecs::secret_text<225>>>);

    auto const pair = key_pair::from_secret(test::from_hex(rfc8410_seed));
    if (!BOOST_TEST(pair.has_value())) {
        return;
    }
    auto const key = pair->public_key();
    BOOST_TEST(key.has_value() && codecs::encoded_size(formats::pem(formats::spki), *key) == 113);
    BOOST_TEST_EQ(codecs::encoded_size(formats::pem(formats::pkcs8), *pair), 119U);
}

/**
 * The pairs refused by type: an Ed25519 signature's DER (the private formats on WebCrypto are
 * formats_asynchronous_test's, on the shared stand-in).
 */
void refused_pairs() {
    namespace detail = crypto::detail;
    static_assert(detail::refusal_reason_v<formats::der_t, ed25519::signature> ==
                  detail::refusal_reason::no_der_ed25519_bip340);
    static_assert(!detail::pair_accepted<false, formats::der_t, ed25519::signature>());
    static_assert(!detail::pair_accepted<true, formats::der_t, ed25519::signature>());
    static_assert(detail::pair_accepted<false, formats::pkcs8_t, ed25519::keypair>());
    // The public key has no PKCS#8, the key pair no SPKI, the signature no PEM.
    static_assert(!detail::pair_accepted<false, formats::pkcs8_t, ed25519::public_key>());
    static_assert(!detail::pair_accepted<true, formats::spki_t<>, ed25519::keypair>());
    static_assert(!detail::pair_accepted<false, formats::raw_t<formats::compressed_t>,
                                         ed25519::public_key>());
}

// Every pair has the members, so that support/format_checks.hpp never skips them, and they are
// noexcept, as the verbs are on crypto's pairs.
namespace member_checks {
using crypto::test::has_members;
using ed25519::keypair;
using ed25519::public_key;
using ed25519::signature;
using bytes_input = std::span<std::uint8_t const>;
using formats::pem_t;
using formats::pkcs8_t;
using formats::raw_t;
using formats::spki_t;
static_assert(has_members<raw_t<>, public_key>);
static_assert(has_members<spki_t<>, public_key>);
static_assert(has_members<pem_t<spki_t<>>, public_key>);
static_assert(has_members<raw_t<>, keypair>);
static_assert(has_members<pkcs8_t, keypair>);
static_assert(has_members<pem_t<pkcs8_t>, keypair>);
static_assert(has_members<raw_t<>, signature>);
static_assert(noexcept(std::declval<public_key const&>().encode(formats::spki)));
static_assert(noexcept(public_key::decode(formats::spki, std::declval<bytes_input>())));
static_assert(noexcept(public_key::decode(formats::pem(formats::spki), std::string_view{})));
static_assert(noexcept(std::declval<keypair const&>().encode(formats::pem(formats::pkcs8))));
static_assert(noexcept(keypair::decode(formats::pkcs8, std::declval<bytes_input>())));
static_assert(noexcept(std::declval<signature const&>().encode(formats::raw)));
static_assert(noexcept(signature::decode(formats::raw, std::declval<bytes_input>())));
// codecs' decode of each PEM pair is noexcept (one-verb's R10).
static_assert(noexcept(codecs::decode<public_key>(formats::pem(formats::spki),
                                                  std::string_view{})));
static_assert(noexcept(codecs::decode<keypair>(formats::pem(formats::pkcs8), std::string_view{})));
}  // namespace member_checks

/**
 * Every form of every pair on RFC 8410's key pair and a signature of it: the same encoding from
 * crypto::encode, codecs::encode, the members, the span form and codecs' token; the decodes; a
 * short span refused untouched_byte; no heap; strict decoding of the DER; the private results
 * secret.
 */
void every_form() {
    auto const key_pair = ed25519::keypair::from_secret(test::from_hex(rfc8410_seed));
    if (!BOOST_TEST(key_pair.has_value())) {
        return;
    }
    auto const public_key = key_pair->public_key();
    std::array<std::uint8_t, 5> const message{'h', 'e', 'l', 'l', 'o'};
    auto const signature = key_pair->sign(crypto::signing_schemes::eddsa, message);
    if (!BOOST_TEST(public_key.has_value()) || !BOOST_TEST(signature.has_value())) {
        return;
    }
    auto const seed = test::from_hex(rfc8410_seed);
    auto const spki = der_of("PUBLIC KEY", rfc8410_public);
    auto const pkcs8 = der_of("PRIVATE KEY", rfc8410_private);
    crypto::test::check_every_form(formats::raw, *public_key, public_key->bytes());
    crypto::test::check_every_form(formats::spki, *public_key, spki);
    crypto::test::check_every_form(formats::pem(formats::spki), *public_key,
                                   bytes_of(rfc8410_public));
    crypto::test::check_every_form(formats::raw, *key_pair, seed);
    crypto::test::check_every_form(formats::pkcs8, *key_pair, pkcs8);
    crypto::test::check_every_form(formats::pem(formats::pkcs8), *key_pair,
                                   bytes_of(rfc8410_private));
    crypto::test::check_every_form(formats::raw, *signature, signature->bytes());

    crypto::test::check_no_heap(formats::raw, *public_key);
    crypto::test::check_no_heap(formats::spki, *public_key);
    crypto::test::check_no_heap(formats::pem(formats::spki), *public_key);
    crypto::test::check_no_heap(formats::raw, *key_pair);
    crypto::test::check_no_heap(formats::pkcs8, *key_pair);
    crypto::test::check_no_heap(formats::pem(formats::pkcs8), *key_pair);
    crypto::test::check_no_heap(formats::raw, *signature);

    crypto::test::check_strict<formats::spki_t<>, ed25519::public_key>(formats::spki, spki);
    crypto::test::check_strict<formats::pkcs8_t, ed25519::keypair>(formats::pkcs8, pkcs8);

    crypto::test::check_secret_result(formats::pkcs8, *key_pair);
    crypto::test::check_secret_result(formats::pem(formats::pkcs8), *key_pair);
    crypto::test::check_secret_result(formats::raw, *key_pair);

    // The decode bound is each pair's acceptance contract (one-verb's R9).
    crypto::test::check_largest_input<formats::raw_t<>, ed25519::public_key>(formats::raw,
                                                                             public_key->bytes());
    crypto::test::check_largest_input<formats::spki_t<>, ed25519::public_key>(formats::spki, spki);
    crypto::test::check_largest_input<formats::raw_t<>, ed25519::keypair>(formats::raw, seed);
    crypto::test::check_largest_input<formats::pkcs8_t, ed25519::keypair>(formats::pkcs8, pkcs8);
    crypto::test::check_largest_input<formats::raw_t<>, ed25519::signature>(formats::raw,
                                                                            signature->bytes());
}

/**
 * RFC 8410's private PEM, as OpenSSL writes it, through codecs::decode: no heap, and codecs'
 * intermediate, the PKCS#8's 48 bytes, wiped (secure's wipe record).
 */
void private_pem_through_codecs() {
    webcpp::test::clear_wipes();
    std::size_t const before = webcpp::test::allocations();
    auto const decoded =
        codecs::decode<ed25519::keypair>(formats::pem(formats::pkcs8), rfc8410_private);
    std::size_t const after = webcpp::test::allocations();
    BOOST_TEST_EQ(after, before);
    BOOST_TEST(decoded.has_value());
    std::vector<std::size_t> const sizes = webcpp::test::wiped_sizes();
    BOOST_TEST_EQ(std::ranges::count(sizes, std::size_t{48}), 1);
}

/** A key pair's raw is its secret() and from_secret under the format's name (design R2). */
void key_pair_raw() {
    auto const key_pair = ed25519::keypair::generate();
    if (!BOOST_TEST(key_pair.has_value())) {
        return;
    }
    auto const encoded = crypto::encode(formats::raw, *key_pair);
    auto const seed = key_pair->secret();
    if (!BOOST_TEST(encoded.has_value()) || !BOOST_TEST(seed.has_value())) {
        return;
    }
    BOOST_TEST(std::ranges::equal(encoded->view(), seed->bytes()));
    auto const decoded = crypto::decode<ed25519::keypair>(formats::raw, seed->bytes());
    BOOST_TEST(decoded.has_value() && decoded->public_key().has_value() &&
               *decoded->public_key() == *key_pair->public_key());
    // Another size is from_secret's refusal.
    auto const short_seed =
        crypto::decode<ed25519::keypair>(formats::raw, std::span(seed->bytes()).first(31));
    BOOST_TEST(!short_seed.has_value() && short_seed.error() == crypto::error::invalid_key_size);
    auto const key_bytes = key_pair->public_key()->bytes();
    auto const short_key =
        crypto::decode<ed25519::public_key>(formats::raw, std::span(key_bytes).first(31));
    BOOST_TEST(!short_key.has_value() && short_key.error() == crypto::error::invalid_public_key);
}

/**
 * Wycheproof's EdDSA file (testvectors_v1/ed25519_test.json): each group's public key, its raw 32
 * bytes, its DER (an SPKI) and its PEM, decoded to the same key and encoded again to the same
 * bytes and text.
 */
void wycheproof_public_keys() {
    auto const document = test::wycheproof_file("/testvectors_v1/ed25519_test.json");
    if (document.is_null()) {
        return;
    }
    std::size_t groups = 0;
    for (auto const& group : document.at("testGroups").as_array()) {
        ++groups;
        auto const raw = test::from_hex(test::json_text(group.at("publicKey").at("pk")));
        auto const der = test::from_hex(test::json_text(group.at("publicKeyDer")));
        auto const text = test::json_text(group.at("publicKeyPem"));
        auto const from_raw = crypto::decode<ed25519::public_key>(formats::raw, raw);
        auto const from_der = crypto::decode<ed25519::public_key>(formats::spki, der);
        auto const from_text =
            crypto::decode<ed25519::public_key>(formats::pem(formats::spki), text);
        if (!BOOST_TEST(from_raw.has_value() && from_der.has_value() && from_text.has_value())) {
            static_cast<void>(
                std::fprintf(stderr, "Wycheproof's key refused: %s\n", test::to_hex(raw).c_str()));
            continue;
        }
        BOOST_TEST(*from_der == *from_raw);
        BOOST_TEST(*from_text == *from_raw);
        auto const raw_again = crypto::encode(formats::raw, *from_raw);
        auto const der_again = crypto::encode(formats::spki, *from_raw);
        auto const text_again = crypto::encode(formats::pem(formats::spki), *from_raw);
        BOOST_TEST(raw_again.has_value() && bytes_of(raw_again->view()) == raw);
        BOOST_TEST(der_again.has_value() && bytes_of(der_again->view()) == der);
        BOOST_TEST(text_again.has_value() && text_again->view() == text);
    }
    BOOST_TEST(groups > 0U);
}

/** The constants of design D30: the 12 and 16 bytes before the key (PEM's sizes: bounds). */
void layouts() {
    std::array<std::uint8_t, 32> key{};
    for (std::size_t i = 0; i < key.size(); ++i) {
        key[i] = static_cast<std::uint8_t>(i);
    }
    std::string const key_hex = test::to_hex(key);
    auto const ed_spki = crypto::encode(formats::spki, *ed25519::public_key::from_bytes(key));
    BOOST_TEST(ed_spki.has_value() &&
               test::to_hex(ed_spki->view()) == "302a300506032b6570032100" + key_hex);
    auto const pair = ed25519::keypair::from_secret(key);
    BOOST_TEST(pair.has_value());
    if (pair) {
        auto const ed_pkcs8 = crypto::encode(formats::pkcs8, *pair);
        BOOST_TEST(ed_pkcs8.has_value() &&
                   test::to_hex(ed_pkcs8->view()) == "302e020100300506032b657004220420" + key_hex);
    }
}

/** A signature through its raw bytes and back, by the members. */
void signature_round_trip(ed25519::signature const& signature) {
    auto const signature_bytes = signature.encode(formats::raw);
    if (!BOOST_TEST(signature_bytes.has_value())) {
        return;
    }
    auto const signature_again = ed25519::signature::decode(formats::raw, signature_bytes->view());
    BOOST_TEST(signature_again.has_value() && *signature_again == signature);
}

/**
 * A generated Ed25519 key pair through its SPKI, its PKCS#8 and their PEM, and back, by the free
 * verbs and by the members; the decoded key pair signs as the first does.
 */
void ed25519_round_trip() {
    std::array<std::uint8_t, 7> const message{'m', 'e', 's', 's', 'a', 'g', 'e'};
    auto const pair = ed25519::keypair::generate();
    BOOST_TEST(pair.has_value());
    if (!pair) {
        return;
    }
    auto const public_key = pair->public_key();
    BOOST_TEST(public_key.has_value());
    if (!public_key) {
        return;
    }
    auto const spki = public_key->encode(formats::spki);
    auto const decoded_public =
        spki ? ed25519::public_key::decode(formats::spki, spki->view())
             : codecs::result<ed25519::public_key>(crypto::error::invalid_encoding);
    BOOST_TEST(decoded_public.has_value() && *decoded_public == *public_key);
    auto const text = pair->encode(formats::pem(formats::pkcs8));
    if (!BOOST_TEST(text.has_value())) {
        return;
    }
    auto const decoded = ed25519::keypair::decode(formats::pem(formats::pkcs8), text->view());
    BOOST_TEST(decoded.has_value());
    if (!decoded) {
        return;
    }
    BOOST_TEST(decoded->public_key().has_value() && *decoded->public_key() == *public_key);
    auto const signed_again = decoded->sign(crypto::signing_schemes::eddsa, message);
    auto const signed_first = pair->sign(crypto::signing_schemes::eddsa, message);
    BOOST_TEST(signed_again.has_value() && signed_first.has_value() &&
               *signed_again == *signed_first);
    if (signed_first) {
        signature_round_trip(*signed_first);
    }
}

void round_trips() {
    for (int round = 0; round < 64; ++round) {
        ed25519_round_trip();
    }
}

void malformed_der() {
    std::array<std::uint8_t, 32> key{};
    key.fill(0x42);
    auto const pair = ed25519::keypair::from_secret(key);
    auto const x_pair = x25519::keypair::from_secret(key);
    if (!BOOST_TEST(pair.has_value()) || !BOOST_TEST(x_pair.has_value()) ||
        !BOOST_TEST(pair->public_key().has_value())) {
        return;
    }
    std::vector<std::uint8_t> const ed_spki_bytes =
        encoded_bytes(formats::spki, *ed25519::public_key::from_bytes(key));
    std::vector<std::uint8_t> const ed_pkcs8_bytes = encoded_bytes(formats::pkcs8, *pair);

    // X25519's OID, its SPKI and PKCS#8 of the same bytes.
    crypto::test::check_refused<ed25519::public_key>(
        formats::spki, encoded_bytes(formats::spki, *x25519::public_key::from_bytes(key)),
        crypto::error::invalid_encoding, "X25519's OID");
    crypto::test::check_refused<ed25519::keypair>(formats::pkcs8,
                                                  encoded_bytes(formats::pkcs8, *x_pair),
                                                  crypto::error::invalid_encoding, "X25519's OID");

    // The framing, PKCS#8 version 2, Ed448's OID (1.3.101.113), each prefix byte changed.
    crypto::test::check_rfc8410_der<ed25519::public_key, ed25519::keypair>(
        ed_spki_bytes, ed_pkcs8_bytes, pair->public_key()->bytes(), 0x71);
}

/**
 * PEM as Windows and OpenSSL's tools write it (Review Focus 1): CRLF line ends and no final line
 * feed decode to the key, through codecs' armor; explanatory text before BEGIN, as `openssl pkey
 * -text` prints it, is codecs' invalid_prefix, never a key; the other label is refused, and a
 * hand-built pem_t reads and writes the inner format's label alone (support/format_checks.hpp).
 */
void pem_variants() {
    auto const expected =
        crypto::decode<ed25519::keypair>(formats::pem(formats::pkcs8), rfc8410_private);
    if (!BOOST_TEST(expected.has_value()) || !BOOST_TEST(expected->public_key().has_value())) {
        return;
    }
    auto const expected_public = *expected->public_key();
    crypto::test::check_pem_variants<ed25519::keypair>(
        formats::pem(formats::pkcs8), rfc8410_private,
        "ED25519 Private-Key:\npriv:\n    d4:ee:72:db:f9:13:58:4a\n",
        [&](codecs::result<ed25519::keypair> const& decoded) {
            return decoded.has_value() && decoded->public_key().has_value() &&
                   *decoded->public_key() == expected_public;
        });
    crypto::test::check_pem_variants<ed25519::public_key>(
        formats::pem(formats::spki), rfc8410_public, "ED25519 Public-Key:\n",
        [&](codecs::result<ed25519::public_key> const& decoded) {
            return decoded.has_value() && *decoded == expected_public;
        });
    crypto::test::check_pem_labels(*expected, expected_public);
}

/**
 * A moved-from key pair given to every private format (Review Focus 3): invalid_state, nothing
 * written to a span, no partial secret in a result; encode takes its key pair by reference, so
 * a std::move at the call moves nothing (support/format_checks.hpp).
 */
void moved_from_key_pair() {
    auto moved = ed25519::keypair::from_secret(test::from_hex(rfc8410_seed));
    if (BOOST_TEST(moved.has_value())) {
        crypto::test::check_moved_from_key_pair(*moved);
    }
}

}  // namespace

int main() {
    rfc8410_keys();
    bounds();
    refused_pairs();
    every_form();
    private_pem_through_codecs();
    key_pair_raw();
    wycheproof_public_keys();
    layouts();
    round_trips();
    malformed_der();
    pem_variants();
    moved_from_key_pair();
    return test::exit_status(boost::report_errors());
}
