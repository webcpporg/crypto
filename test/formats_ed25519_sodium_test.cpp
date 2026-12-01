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
// refused by every private format with nothing written (Review Focus 3); and every malformed DER
// refused with invalid_encoding: the other curve's OID, a trailing byte, a length in long form,
// PKCS#8 version 2 with the public key (30 51, 83 bytes, and RFC 8410's with an attribute), each
// byte of a prefix changed. X25519's SPKI and PKCS#8 and crypto::pem's armour and unarmour keep
// their own checks here, on their own names.

#include <webcpp/codecs.hpp>
#include <webcpp/crypto/backends/sodium.hpp>
#include <webcpp/crypto/curves/ed25519.hpp>
#include <webcpp/crypto/curves/ed25519/formats.hpp>
#include <webcpp/crypto/curves/x25519.hpp>
#include <webcpp/crypto/curves/x25519/formats.hpp>
#include <webcpp/crypto/error.hpp>
#include <webcpp/crypto/formats.hpp>
#include <webcpp/crypto/pem.hpp>
#include <webcpp/crypto/random_device.hpp>
#include <webcpp/crypto/signing.hpp>
#include <webcpp/test/exit_status.hpp>

#include "support/format_checks.hpp"
#include "support/hex.hpp"
#include "support/test_data.hpp"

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
namespace pem = webcpp::crypto::pem;
namespace test = webcpp::test;
namespace json = boost::json;

namespace {

/** A backend whose key pairs live in WebCrypto, as part B's browser backend's will (design D7). */
struct stand_in_browser {};

}  // namespace

template <>
inline constexpr bool webcpp::crypto::detail::asynchronous_backend_v<stand_in_browser> = true;

namespace {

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

// The byte an output is filled with before a call, which a refusal must leave in every place.
constexpr std::uint8_t untouched_byte = 0xa5;
constexpr char untouched_char = '#';

/** The bytes of a key, as a vector a test compares. */
std::vector<std::uint8_t> bytes_of(std::span<std::uint8_t const> key) {
    return {key.begin(), key.end()};
}

/** The characters of a text, as the bytes a check of support/format_checks.hpp takes. */
std::vector<std::uint8_t> bytes_of_text(std::string_view text) {
    return {text.begin(), text.end()};
}

/** Whether every byte of a buffer is still the sentinel. */
bool all_untouched(std::span<std::uint8_t const> out) {
    return std::ranges::all_of(out, [](std::uint8_t b) { return b == untouched_byte; });
}

/** Whether every character of a buffer is still the sentinel. */
bool all_untouched(std::span<char const> out) {
    return std::ranges::all_of(out, [](char c) { return c == untouched_char; });
}

/** The DER of a PEM text, through pem::unarmour, or empty on a refusal (checked by the caller). */
std::vector<std::uint8_t> der_of(std::string_view label, std::string_view text) {
    std::vector<std::uint8_t> der(text.size());
    auto const written = pem::unarmour(label, text, der);
    BOOST_TEST(written.has_value());
    der.resize(written ? *written : 0);
    return der;
}

/** The PEM text of DER, through pem::armour. */
std::string text_of(std::string_view label, std::span<std::uint8_t const> der) {
    std::string text(pem::armoured_size(label.size(), der.size()), untouched_char);
    auto const written = pem::armour(label, der, text);
    BOOST_TEST(written.has_value());
    BOOST_TEST(written.has_value() && *written == text.size());
    return text;
}

/** An Ed25519 SPKI refused by crypto::decode with invalid_encoding. */
void ed25519_spki_refused(std::vector<std::uint8_t> const& spki, char const* what) {
    auto const decoded = crypto::decode<ed25519::public_key>(formats::spki, spki);
    if (!BOOST_TEST(!decoded.has_value() && decoded.error() == crypto::error::invalid_encoding)) {
        static_cast<void>(std::fprintf(stderr, "Ed25519 SPKI accepted: %s\n", what));
    }
}

/** An X25519 SPKI refused by decode_spki with invalid_encoding. */
void x25519_spki_refused(std::vector<std::uint8_t> const& spki, char const* what) {
    auto const decoded = x25519::decode_spki(spki);
    if (!BOOST_TEST(!decoded.has_value() && decoded.error() == crypto::error::invalid_encoding)) {
        static_cast<void>(std::fprintf(stderr, "X25519 SPKI accepted: %s\n", what));
    }
}

/** An Ed25519 PKCS#8 refused by crypto::decode with invalid_encoding. */
void ed25519_pkcs8_refused(std::vector<std::uint8_t> const& pkcs8, char const* what) {
    auto const decoded = crypto::decode<ed25519::keypair>(formats::pkcs8, pkcs8);
    if (!BOOST_TEST(!decoded.has_value() && decoded.error() == crypto::error::invalid_encoding)) {
        static_cast<void>(std::fprintf(stderr, "Ed25519 PKCS#8 accepted: %s\n", what));
    }
}

/** An X25519 PKCS#8 refused by decode_pkcs8 with invalid_encoding. */
void x25519_pkcs8_refused(std::vector<std::uint8_t> const& pkcs8, char const* what) {
    auto const decoded = x25519::decode_pkcs8(pkcs8);
    if (!BOOST_TEST(!decoded.has_value() && decoded.error() == crypto::error::invalid_encoding)) {
        static_cast<void>(std::fprintf(stderr, "X25519 PKCS#8 accepted: %s\n", what));
    }
}

/** A PEM text refused by unarmour with invalid_encoding, nothing written. */
void pem_refused(std::string_view label, std::string_view text, char const* what) {
    std::vector<std::uint8_t> out(text.size() + 64, untouched_byte);
    auto const written = pem::unarmour(label, text, out);
    if (!BOOST_TEST(!written.has_value() && written.error() == crypto::error::invalid_encoding)) {
        static_cast<void>(std::fprintf(stderr, "PEM accepted: %s\n", what));
    }
    BOOST_TEST(all_untouched(out));
}

/** The text with every occurrence of from replaced by to. */
std::string replaced(std::string_view text, std::string_view from, std::string_view to) {
    std::string out;
    std::size_t at = 0;
    for (auto found = text.find(from); found != std::string_view::npos;
         found = text.find(from, at)) {
        out.append(text.substr(at, found - at)).append(to);
        at = found + from.size();
    }
    out.append(text.substr(at));
    return out;
}

/** A PEM text whose body is wrapped at width characters instead of 64. */
std::string rewrapped(std::string_view text, std::size_t width) {
    auto const begin = text.find('\n') + 1;
    auto const end = text.rfind("-----END");
    std::string body;
    for (char const c : text.substr(begin, end - begin)) {
        if (c != '\n') {
            body += c;
        }
    }
    std::string out{text.substr(0, begin)};
    for (std::size_t at = 0; at < body.size(); at += width) {
        out.append(body.substr(at, width)).append("\n");
    }
    return out.append(text.substr(end));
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
    BOOST_TEST(spki.has_value() &&
               bytes_of(spki->view()) == der_of(pem::public_key_label, rfc8410_public));
    auto const pkcs8 = crypto::encode(formats::pkcs8, *key_pair);
    BOOST_TEST(pkcs8.has_value() &&
               bytes_of(pkcs8->view()) == der_of(pem::private_key_label, rfc8410_private));

    // Section 10.3's version 2, with an attribute and the public key: 114 bytes of DER, past
    // the decode bound in PEM, and refused as DER.
    auto const version2 =
        crypto::decode<ed25519::keypair>(formats::pem(formats::pkcs8), rfc8410_private_v2);
    BOOST_TEST(!version2.has_value() && version2.error() == crypto::error::invalid_encoding);
    ed25519_pkcs8_refused(der_of(pem::private_key_label, rfc8410_private_v2),
                          "RFC 8410's version 2");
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

/** The pairs refused by type: an Ed25519 signature's DER, and every private format on WebCrypto. */
void refused_pairs() {
    namespace detail = crypto::detail;
    static_assert(detail::refusal_reason_v<formats::der_t, ed25519::signature> ==
                  detail::refusal_reason::no_der_ed25519_bip340);
    static_assert(!detail::pair_accepted<false, formats::der_t, ed25519::signature>());
    static_assert(!detail::pair_accepted<true, formats::der_t, ed25519::signature>());
    using browser_pair = ed25519::basic_keypair<stand_in_browser>;
    static_assert(detail::refusal_reason_v<formats::raw_t<>, browser_pair> ==
                  detail::refusal_reason::private_on_asynchronous);
    static_assert(detail::refusal_reason_v<formats::pkcs8_t, browser_pair> ==
                  detail::refusal_reason::private_on_asynchronous);
    static_assert(detail::refusal_reason_v<formats::pem_t<formats::pkcs8_t>, browser_pair> ==
                  detail::refusal_reason::private_on_asynchronous);
    static_assert(!detail::pair_accepted<false, formats::pkcs8_t, browser_pair>());
    static_assert(!detail::pair_accepted<true, formats::pem_t<formats::pkcs8_t>, browser_pair>());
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
    auto const spki = der_of(pem::public_key_label, rfc8410_public);
    auto const pkcs8 = der_of(pem::private_key_label, rfc8410_private);
    crypto::test::check_every_form(formats::raw, *public_key, public_key->bytes());
    crypto::test::check_every_form(formats::spki, *public_key, spki);
    crypto::test::check_every_form(formats::pem(formats::spki), *public_key,
                                   bytes_of_text(rfc8410_public));
    crypto::test::check_every_form(formats::raw, *key_pair, seed);
    crypto::test::check_every_form(formats::pkcs8, *key_pair, pkcs8);
    crypto::test::check_every_form(formats::pem(formats::pkcs8), *key_pair,
                                   bytes_of_text(rfc8410_private));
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

/** The text of a JSON string. */
std::string text_of_json(json::value const& value) {
    return std::string(std::string_view(value.as_string()));
}

/**
 * Wycheproof's EdDSA file (testvectors_v1/ed25519_test.json): each group's public key, its raw 32
 * bytes, its DER (an SPKI) and its PEM, decoded to the same key and encoded again to the same
 * bytes and text.
 */
void wycheproof_public_keys() {
    auto const document_text =
        test::read_file(WEBCPP_TEST_WYCHEPROOF "/testvectors_v1/ed25519_test.json");
    boost::system::error_code parse_error;
    auto const document = json::parse(document_text, parse_error);
    if (!BOOST_TEST(!parse_error)) {
        return;
    }
    std::size_t groups = 0;
    for (auto const& group : document.at("testGroups").as_array()) {
        ++groups;
        auto const raw = test::from_hex(text_of_json(group.at("publicKey").at("pk")));
        auto const der = test::from_hex(text_of_json(group.at("publicKeyDer")));
        auto const text = text_of_json(group.at("publicKeyPem"));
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

/** The constants of design D30: the 12 and 16 bytes before the key, for each curve. */
void layouts() {
    std::array<std::uint8_t, 32> key{};
    for (std::size_t i = 0; i < key.size(); ++i) {
        key[i] = static_cast<std::uint8_t>(i);
    }
    std::string const key_hex = test::to_hex(key);
    auto const ed_spki = crypto::encode(formats::spki, *ed25519::public_key::from_bytes(key));
    BOOST_TEST(ed_spki.has_value() &&
               test::to_hex(ed_spki->view()) == "302a300506032b6570032100" + key_hex);
    std::array<std::uint8_t, 48> out{};
    auto written = x25519::encode_spki(key, out);
    BOOST_TEST(written.has_value() && *written == 44);
    BOOST_TEST_EQ(test::to_hex(std::span(out).first(44)), "302a300506032b656e032100" + key_hex);
    written = x25519::encode_pkcs8(key, out);
    BOOST_TEST(written.has_value() && *written == 48);
    BOOST_TEST_EQ(test::to_hex(out), "302e020100300506032b656e04220420" + key_hex);
    auto const pair = ed25519::keypair::from_secret(key);
    BOOST_TEST(pair.has_value());
    if (pair) {
        auto const ed_pkcs8 = crypto::encode(formats::pkcs8, *pair);
        BOOST_TEST(ed_pkcs8.has_value() &&
                   test::to_hex(ed_pkcs8->view()) == "302e020100300506032b657004220420" + key_hex);
    }
    static_assert(x25519::max_spki_size == 44 && x25519::max_pkcs8_size == 48);
    static_assert(pem::armoured_size(10, 44) == 27 + 61 + 25);
    static_assert(pem::armoured_size(11, 48) == 28 + 65 + 26);
    static_assert(pem::armoured_size(11, 0) == 28 + 26);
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

/** A drawn X25519 secret key through its SPKI and its PKCS#8, and back. */
void x25519_round_trip() {
    std::array<std::uint8_t, 32> secret_key{};
    BOOST_TEST(crypto::random_device().fill(secret_key).has_value());
    auto const x_key = x25519::keypair::from_secret(secret_key);
    if (!BOOST_TEST(x_key.has_value())) {
        return;
    }
    auto const x_public = x_key->public_key().value().bytes();
    std::array<std::uint8_t, x25519::max_spki_size> x_spki{};
    BOOST_TEST(x25519::encode_spki(x_public, x_spki).has_value());
    auto const x_decoded_public = x25519::decode_spki(x_spki);
    BOOST_TEST(x_decoded_public.has_value() && *x_decoded_public == x_public);
    std::array<std::uint8_t, x25519::max_pkcs8_size> x_pkcs8{};
    BOOST_TEST(x25519::encode_pkcs8(secret_key, x_pkcs8).has_value());
    auto const x_decoded = x25519::decode_pkcs8(x_pkcs8);
    BOOST_TEST(x_decoded.has_value() && std::ranges::equal(x_decoded->bytes(), secret_key));
}

void round_trips() {
    for (int round = 0; round < 64; ++round) {
        ed25519_round_trip();
        x25519_round_trip();
    }
}

/** The bytes of a value's encoding, as a vector the malformed cases change. */
template <class Format, class Value>
std::vector<std::uint8_t> encoded_bytes(Format const& format, Value const& value) {
    auto const encoded = crypto::encode(format, value);
    BOOST_TEST(encoded.has_value());
    return encoded ? bytes_of(encoded->view()) : std::vector<std::uint8_t>{};
}

void malformed_der() {
    std::array<std::uint8_t, 32> key{};
    key.fill(0x42);
    std::array<std::uint8_t, 44> x_spki{};
    std::array<std::uint8_t, 48> x_pkcs8{};
    BOOST_TEST(x25519::encode_spki(key, x_spki).has_value());
    BOOST_TEST(x25519::encode_pkcs8(key, x_pkcs8).has_value());
    auto const pair = ed25519::keypair::from_secret(key);
    if (!BOOST_TEST(pair.has_value())) {
        return;
    }
    std::vector<std::uint8_t> const ed_spki_bytes =
        encoded_bytes(formats::spki, *ed25519::public_key::from_bytes(key));
    std::vector<std::uint8_t> const x_spki_bytes = bytes_of(x_spki);
    std::vector<std::uint8_t> const ed_pkcs8_bytes = encoded_bytes(formats::pkcs8, *pair);
    std::vector<std::uint8_t> const x_pkcs8_bytes = bytes_of(x_pkcs8);
    BOOST_TEST(crypto::decode<ed25519::public_key>(formats::spki, ed_spki_bytes).has_value());
    BOOST_TEST(x25519::decode_spki(x_spki_bytes).has_value());
    BOOST_TEST(crypto::decode<ed25519::keypair>(formats::pkcs8, ed_pkcs8_bytes).has_value());
    BOOST_TEST(x25519::decode_pkcs8(x_pkcs8_bytes).has_value());

    // Each curve's OID under the other.
    x25519_spki_refused(ed_spki_bytes, "Ed25519's OID");
    ed25519_spki_refused(x_spki_bytes, "X25519's OID");
    x25519_pkcs8_refused(ed_pkcs8_bytes, "Ed25519's OID");
    ed25519_pkcs8_refused(x_pkcs8_bytes, "X25519's OID");

    // A trailing byte, and one byte short.
    for (auto const* der : {&ed_spki_bytes, &x_spki_bytes, &ed_pkcs8_bytes, &x_pkcs8_bytes}) {
        auto longer = *der;
        longer.push_back(0);
        auto shorter = *der;
        shorter.pop_back();
        if (der == &ed_spki_bytes) {
            ed25519_spki_refused(longer, "a trailing byte");
            ed25519_spki_refused(shorter, "a byte short");
        } else if (der == &x_spki_bytes) {
            x25519_spki_refused(longer, "a trailing byte");
            x25519_spki_refused(shorter, "a byte short");
        } else if (der == &ed_pkcs8_bytes) {
            ed25519_pkcs8_refused(longer, "a trailing byte");
            ed25519_pkcs8_refused(shorter, "a byte short");
        } else {
            x25519_pkcs8_refused(longer, "a trailing byte");
            x25519_pkcs8_refused(shorter, "a byte short");
        }
    }
    ed25519_spki_refused({}, "nothing");
    ed25519_pkcs8_refused({}, "nothing");

    // The outer SEQUENCE's length in long form (30 81 2a), which BER allows and DER does not.
    auto long_spki = ed_spki_bytes;
    long_spki[1] = 0x81;
    long_spki.insert(long_spki.begin() + 2, 0x2a);
    ed25519_spki_refused(long_spki, "a length in long form");
    auto long_pkcs8 = ed_pkcs8_bytes;
    long_pkcs8[1] = 0x81;
    long_pkcs8.insert(long_pkcs8.begin() + 2, 0x2e);
    ed25519_pkcs8_refused(long_pkcs8, "a length in long form");

    // PKCS#8 version 2 (RFC 5958's OneAsymmetricKey with the public key, [1] IMPLICIT): 30 51, 83
    // bytes, the size design's "Deferred: PKCS#8 v2" gives, past today's decode bound.
    auto version2 = ed_pkcs8_bytes;
    version2[1] = 0x51;
    version2[4] = 0x01;
    std::array<std::uint8_t, 32> public_key{};
    if (pair->public_key()) {
        public_key = pair->public_key()->bytes();
    }
    version2.insert(version2.end(), {0x81, 0x21, 0x00});
    version2.insert(version2.end(), public_key.begin(), public_key.end());
    BOOST_TEST_EQ(version2.size(), 83U);
    ed25519_pkcs8_refused(version2, "PKCS#8 version 2 with the public key");
    auto version1_marked_2 = ed_pkcs8_bytes;
    version1_marked_2[4] = 0x01;
    ed25519_pkcs8_refused(version1_marked_2, "PKCS#8 marked version 2 without the public key");

    // Ed448's OID (1.3.101.113) and X448's (1.3.101.111).
    auto ed448 = ed_spki_bytes;
    ed448[8] = 0x71;
    ed25519_spki_refused(ed448, "Ed448's OID");
    auto x448 = x_pkcs8_bytes;
    x448[10] = 0x6f;
    x25519_pkcs8_refused(x448, "X448's OID");

    // Each byte of each prefix changed.
    for (std::size_t at = 0; at < 12; ++at) {
        auto changed = ed_spki_bytes;
        changed[at] ^= 0x01U;
        ed25519_spki_refused(changed, "an SPKI prefix byte changed");
        changed = x_spki_bytes;
        changed[at] ^= 0x01U;
        x25519_spki_refused(changed, "an SPKI prefix byte changed");
    }
    for (std::size_t at = 0; at < 16; ++at) {
        auto changed = ed_pkcs8_bytes;
        changed[at] ^= 0x01U;
        ed25519_pkcs8_refused(changed, "a PKCS#8 prefix byte changed");
        changed = x_pkcs8_bytes;
        changed[at] ^= 0x01U;
        x25519_pkcs8_refused(changed, "a PKCS#8 prefix byte changed");
    }
}

/**
 * PEM as Windows and OpenSSL's tools write it (Review Focus 1): CRLF line ends and no final line
 * feed decode to the key, through codecs' armor; explanatory text before BEGIN, as `openssl pkey
 * -text` prints it, is codecs' invalid_prefix, never a key.
 */
void pem_variants() {
    auto const expected =
        crypto::decode<ed25519::keypair>(formats::pem(formats::pkcs8), rfc8410_private);
    if (!BOOST_TEST(expected.has_value())) {
        return;
    }
    auto const expected_public = expected->public_key();
    auto const same_key = [&](codecs::result<ed25519::keypair> const& decoded) {
        return decoded.has_value() && decoded->public_key().has_value() &&
               *decoded->public_key() == *expected_public;
    };
    BOOST_TEST(same_key(crypto::decode<ed25519::keypair>(formats::pem(formats::pkcs8),
                                                         replaced(rfc8410_private, "\n", "\r\n"))));
    BOOST_TEST(same_key(crypto::decode<ed25519::keypair>(
        formats::pem(formats::pkcs8), rfc8410_private.substr(0, rfc8410_private.size() - 1))));
    BOOST_TEST(same_key(crypto::decode<ed25519::keypair>(
        formats::pem(formats::pkcs8),
        replaced(rfc8410_private.substr(0, rfc8410_private.size() - 1), "\n", "\r\n"))));
    auto const public_crlf = crypto::decode<ed25519::public_key>(
        formats::pem(formats::spki), replaced(rfc8410_public, "\n", "\r\n"));
    BOOST_TEST(public_crlf.has_value() && *public_crlf == *expected_public);

    std::string const explained =
        "ED25519 Private-Key:\npriv:\n    d4:ee:72:db:f9:13:58:4a\n" + std::string(rfc8410_private);
    auto const refused = crypto::decode<ed25519::keypair>(formats::pem(formats::pkcs8), explained);
    BOOST_TEST(!refused.has_value() && refused.error() == codecs::error::invalid_prefix);
    std::string const explained_public = "ED25519 Public-Key:\n" + std::string(rfc8410_public);
    auto const refused_public =
        crypto::decode<ed25519::public_key>(formats::pem(formats::spki), explained_public);
    BOOST_TEST(!refused_public.has_value() &&
               refused_public.error() == codecs::error::invalid_prefix);
    // The other label is the armor's refusal too.
    auto const other_label =
        crypto::decode<ed25519::keypair>(formats::pem(formats::pkcs8), rfc8410_public);
    BOOST_TEST(!other_label.has_value() && other_label.error() == codecs::error::invalid_prefix);
}

/**
 * A moved-from key pair and a span too short as well: the value codecs give the value's fault
 * first, as codecs orders an encode's; codecs' buffer form, which checks the exact size before it
 * calls them, refuses the size first. Nothing is written either way.
 */
void moved_from_short_spans(ed25519::keypair const& source) {
    std::array<std::uint8_t, 48> pkcs8_out{};
    pkcs8_out.fill(untouched_byte);
    std::array<std::uint8_t, 32> raw_out{};
    raw_out.fill(untouched_byte);
    using raw_codec = codecs::value_codec<formats::raw_t<>, ed25519::keypair>;
    using pkcs8_codec = codecs::value_codec<formats::pkcs8_t, ed25519::keypair>;
    auto const short_raw = raw_codec::encode(formats::raw, source, std::span(raw_out).first(31));
    BOOST_TEST(!short_raw.has_value() && short_raw.error() == crypto::error::invalid_state);
    auto const short_pkcs8 =
        pkcs8_codec::encode(formats::pkcs8, source, std::span(pkcs8_out).first(47));
    BOOST_TEST(!short_pkcs8.has_value() && short_pkcs8.error() == crypto::error::invalid_state);
    auto const short_span = crypto::encode(formats::pkcs8, source, std::span(pkcs8_out).first(47));
    BOOST_TEST(!short_span.has_value() && short_span.error() == codecs::error::output_too_small);
    BOOST_TEST(all_untouched(raw_out));
    BOOST_TEST(all_untouched(pkcs8_out));
}

/**
 * A moved-from key pair given to every private format (Review Focus 3): invalid_state, nothing
 * written to a span, no partial secret in a result; encode takes its key pair by reference, so
 * a std::move at the call moves nothing.
 */
void moved_from_key_pair() {
    auto moved = ed25519::keypair::from_secret(test::from_hex(rfc8410_seed));
    if (!BOOST_TEST(moved.has_value())) {
        return;
    }
    // encode takes a const reference: the key pair given with std::move is still whole.
    // NOLINTNEXTLINE(performance-move-const-arg,hicpp-move-const-arg): the call this pins
    auto const not_moved = crypto::encode(formats::pkcs8, std::move(*moved));
    BOOST_TEST(not_moved.has_value());
    // NOLINTNEXTLINE(bugprone-use-after-move,hicpp-invalid-access-moved): encode moved nothing
    BOOST_TEST(moved->public_key().has_value());

    auto const taken = std::move(*moved);
    static_cast<void>(taken);
    // NOLINTBEGIN(bugprone-use-after-move,hicpp-invalid-access-moved): the moved-from key pair
    // is what this case gives each private format
    ed25519::keypair const& source = *moved;
    auto const pkcs8 = crypto::encode(formats::pkcs8, source);
    BOOST_TEST(!pkcs8.has_value() && pkcs8.error() == crypto::error::invalid_state);
    auto const raw = crypto::encode(formats::raw, source);
    BOOST_TEST(!raw.has_value() && raw.error() == crypto::error::invalid_state);
    auto const text = crypto::encode(formats::pem(formats::pkcs8), source);
    BOOST_TEST(!text.has_value() && text.error() == crypto::error::invalid_state);
    auto const member = source.encode(formats::pkcs8);
    BOOST_TEST(!member.has_value() && member.error() == crypto::error::invalid_state);

    std::array<std::uint8_t, 48> pkcs8_out{};
    pkcs8_out.fill(untouched_byte);
    auto const pkcs8_written = crypto::encode(formats::pkcs8, source, std::span(pkcs8_out));
    BOOST_TEST(!pkcs8_written.has_value() && pkcs8_written.error() == crypto::error::invalid_state);
    BOOST_TEST(all_untouched(pkcs8_out));
    std::array<std::uint8_t, 32> raw_out{};
    raw_out.fill(untouched_byte);
    auto const raw_written = crypto::encode(formats::raw, source, std::span(raw_out));
    BOOST_TEST(!raw_written.has_value() && raw_written.error() == crypto::error::invalid_state);
    BOOST_TEST(all_untouched(raw_out));
    std::array<char, 225> text_out{};
    text_out.fill(untouched_char);
    auto const text_written =
        crypto::encode(formats::pem(formats::pkcs8), source, std::span(text_out));
    BOOST_TEST(!text_written.has_value() && text_written.error() == crypto::error::invalid_state);
    BOOST_TEST(all_untouched(text_out));

    moved_from_short_spans(source);
    // NOLINTEND(bugprone-use-after-move,hicpp-invalid-access-moved)
}

void malformed_pem() {
    // The text accepted, then each change refused.
    BOOST_TEST_EQ(der_of(pem::public_key_label, rfc8410_public).size(), 44U);
    pem_refused(pem::private_key_label, rfc8410_public, "another label than the expected");
    pem_refused("PUBLIC", rfc8410_public, "a label that is the start of the text's");
    pem_refused(pem::public_key_label,
                replaced(rfc8410_public, "END PUBLIC KEY", "END PRIVATE KEY"),
                "an END label other than the BEGIN's");
    pem_refused(pem::private_key_label, rewrapped(rfc8410_private, 63), "a line of 63 characters");
    pem_refused(pem::private_key_label, rewrapped(rfc8410_private_v2, 65),
                "a line of 65 characters");
    pem_refused(pem::private_key_label, rewrapped(rfc8410_private_v2, 76),
                "lines of 76 characters");
    pem_refused(pem::public_key_label, replaced(rfc8410_public, "\n", "\r\n"), "carriage returns");
    pem_refused(pem::public_key_label, replaced(rfc8410_public, "ZuE=\n", "ZuE=\r\n"),
                "a carriage return on one line");
    pem_refused(pem::public_key_label, rfc8410_public.substr(0, rfc8410_public.size() - 1),
                "no line feed after END");
    pem_refused(pem::public_key_label, std::string(rfc8410_public) + "\n",
                "an empty line after END");
    pem_refused(pem::public_key_label, "\n" + std::string(rfc8410_public),
                "an empty line before BEGIN");
    pem_refused(pem::public_key_label, "text\n" + std::string(rfc8410_public), "text before BEGIN");
    pem_refused(pem::public_key_label, replaced(rfc8410_public, "-----\nMCow", "-----\n\nMCow"),
                "an empty line after BEGIN");
    pem_refused(pem::public_key_label, replaced(rfc8410_public, "MCow", " MCow"),
                "a space before the base64");
    pem_refused(pem::public_key_label, replaced(rfc8410_public, "ZuE=", "ZuF="),
                "base64 whose last character carries bits that are not zero");
    pem_refused(pem::public_key_label, replaced(rfc8410_public, "ZuE=", "ZuE"),
                "base64 without its padding");
    pem_refused(pem::public_key_label, replaced(rfc8410_public, "MCow", "MC-w"),
                "a character outside base64");
    pem_refused(pem::public_key_label, replaced(rfc8410_public, "MCow", "MC=w"),
                "padding inside the base64");
    pem_refused(pem::public_key_label, replaced(rfc8410_public, "-----BEGIN", "----BEGIN"),
                "four dashes");
    pem_refused(pem::public_key_label, "", "nothing");
    pem_refused(pem::public_key_label, replaced(rfc8410_public, "ZuE=\n", "ZuE=\n\n"),
                "an empty line before END");
    pem_refused(pem::private_key_label, replaced(rfc8410_private, "VhC\n", "VhC\n\n"),
                "an empty line after a full line, before END");

    // Two armoured bodies spliced: a first line of 64 characters that ends with "==", the
    // base64 of 46 bytes, then another line. Each line is base64 that encodes its bytes again
    // to itself; only padding before the last line makes the text another than armour's.
    std::vector<std::uint8_t> const first(46, 0x5a);
    std::vector<std::uint8_t> const second(10, 0x33);
    std::string const first_text = text_of("X", first);
    std::string const second_text = text_of("X", second);
    std::string const head = "-----BEGIN X-----\n";
    std::string const first_line = first_text.substr(head.size(), 65);
    BOOST_TEST_EQ(first_line.size(), 65U);
    BOOST_TEST(first_line.ends_with("==\n"));
    std::string const spliced = head + first_line + second_text.substr(head.size());
    pem_refused("X", spliced, "padding at the end of a line that is not the last");
}

void outputs_too_small() {
    std::array<std::uint8_t, 32> key{};
    key.fill(7);
    std::array<std::uint8_t, 43> short_out{};
    short_out.fill(untouched_byte);
    auto written = x25519::encode_spki(key, short_out);
    BOOST_TEST(!written && written.error() == crypto::error::invalid_input_size);
    std::array<std::uint8_t, 47> short_pkcs8{};
    short_pkcs8.fill(untouched_byte);
    written = x25519::encode_pkcs8(key, short_pkcs8);
    BOOST_TEST(!written && written.error() == crypto::error::invalid_input_size);
    BOOST_TEST(all_untouched(short_out));
    BOOST_TEST(all_untouched(short_pkcs8));
}

/** X25519 keys of another size write nothing. */
void keys_refused() {
    std::array<std::uint8_t, 32> key{};
    key.fill(7);
    std::array<std::uint8_t, 48> out{};
    out.fill(untouched_byte);
    auto written = x25519::encode_spki(std::span(key).first(31), out);
    BOOST_TEST(!written && written.error() == crypto::error::invalid_public_key);
    written = x25519::encode_pkcs8(std::span(key).first(31), out);
    BOOST_TEST(!written && written.error() == crypto::error::invalid_key_size);
    BOOST_TEST(all_untouched(out));
}

/** PEM one character short to armour, one byte short to unarmour, or under a label PEM cannot
 * carry: nothing written. */
void pem_outputs_refused() {
    auto const spki = der_of(pem::public_key_label, rfc8410_public);
    std::string text(pem::armoured_size(pem::public_key_label.size(), spki.size()) - 1,
                     untouched_char);
    auto const armoured = pem::armour(pem::public_key_label, spki, text);
    BOOST_TEST(!armoured && armoured.error() == crypto::error::invalid_input_size);
    BOOST_TEST(all_untouched(text));
    std::array<std::uint8_t, 43> der{};
    der.fill(untouched_byte);
    auto const unarmoured = pem::unarmour(pem::public_key_label, rfc8410_public, der);
    BOOST_TEST(!unarmoured && unarmoured.error() == crypto::error::invalid_input_size);
    BOOST_TEST(all_untouched(der));

    // A label PEM cannot carry.
    for (std::string_view const label : {
             std::string_view{},
             std::string_view{"A\nB"},
             std::string_view{"-A"},
             std::string_view{"A "},
         }) {
        std::string labelled(pem::armoured_size(label.size(), spki.size()), untouched_char);
        auto const refused = pem::armour(label, spki, labelled);
        BOOST_TEST(!refused && refused.error() == crypto::error::invalid_encoding);
        BOOST_TEST(all_untouched(labelled));
    }
}

/** Every length of DER from 0 to 200 bytes armours to lines of 64 and back. */
void pem_lengths() {
    std::vector<std::uint8_t> der;
    for (std::size_t size = 0; size <= 200; ++size) {
        std::string const text = text_of("X", der);
        std::size_t line_start = text.find('\n') + 1;
        auto const end = text.rfind("-----END X-----\n");
        BOOST_TEST(end != std::string::npos && end + 16 == text.size());
        while (line_start < end) {
            auto const line_end = text.find('\n', line_start);
            auto const width = line_end - line_start;
            BOOST_TEST(width == 64 || (line_end + 1 == end && width > 0 && width < 64));
            line_start = line_end + 1;
        }
        BOOST_TEST(der_of("X", text) == der);
        der.push_back(static_cast<std::uint8_t>((size * 37U) + 11U));
    }
}

}  // namespace

int main() {
    rfc8410_keys();
    bounds();
    refused_pairs();
    every_form();
    key_pair_raw();
    wycheproof_public_keys();
    layouts();
    round_trips();
    malformed_der();
    pem_variants();
    moved_from_key_pair();
    malformed_pem();
    outputs_too_small();
    keys_refused();
    pem_outputs_refused();
    pem_lengths();
    return test::exit_status(boost::report_errors());
}
