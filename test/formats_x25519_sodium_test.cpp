// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// X25519's formats on libsodium (design D4, D11, D30, R36): RFC 7748 section 6.1's Alice through
// raw and pkcs8, whose key pair agrees with Bob's public key on the section's K; both bounds of
// every pair; every form of every pair (support/format_checks.hpp: crypto::encode, codecs::encode,
// the members, the span form, codecs' token, a short span refused untouched), no heap,
// strictness, the secret results; a key pair's raw, its secret() and from_secret; Wycheproof's
// x25519_asn_test.json (SPKI and PKCS#8: the valid and acceptable cases decode, encode again to
// the same bytes and agree on the file's shared secret, or are refused with weak_public_key where
// it is all zero; the invalid ones are invalid_encoding) and x25519_pem_test.json the same way
// through pem(spki) and pem(pkcs8); round trips of random key pairs; a PEM with CRLF lines and
// without its final line feed decoded, and one with text before BEGIN refused; a moved-from key
// pair refused by every private format with nothing written; and every malformed DER refused with
// invalid_encoding: Ed25519's OID, a trailing byte, a length in long form, PKCS#8 version 2 with
// the public key, each byte of a prefix changed.

#include <webcpp/codecs.hpp>
#include <webcpp/crypto/backends/sodium.hpp>
#include <webcpp/crypto/curves/ed25519.hpp>
#include <webcpp/crypto/curves/ed25519/formats.hpp>
#include <webcpp/crypto/curves/x25519.hpp>
#include <webcpp/crypto/curves/x25519/formats.hpp>
#include <webcpp/crypto/error.hpp>
#include <webcpp/crypto/formats.hpp>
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
namespace test = webcpp::test;
namespace json = boost::json;

namespace {

/** A backend whose key pairs live in WebCrypto, as part B's browser backend's will (design D7). */
struct stand_in_browser {};

}  // namespace

template <>
inline constexpr bool webcpp::crypto::detail::asynchronous_backend_v<stand_in_browser> = true;

namespace {

// RFC 7748 section 6.1: Alice's secret key and public key, Bob's public key, and K, the shared
// secret of the two.
constexpr std::string_view alice_secret =
    "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a";
constexpr std::string_view alice_public =
    "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a";
constexpr std::string_view bob_public =
    "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f";
constexpr std::string_view shared_k =
    "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742";
// RFC 8410's layouts around them: the SPKI's 12 bytes and the PKCS#8's 16 (version 1).
constexpr std::string_view spki_prefix = "302a300506032b656e032100";
constexpr std::string_view pkcs8_prefix = "302e020100300506032b656e04220420";
// Alice's public key and key pair in PEM, as OpenSSL writes them.
constexpr std::string_view alice_public_pem =
    "-----BEGIN PUBLIC KEY-----\n"
    "MCowBQYDK2VuAyEAhSDwCYkwp1R0i33ctD73Wg2/Og0mOBr066SpjqqbTmo=\n"
    "-----END PUBLIC KEY-----\n";
constexpr std::string_view alice_private_pem =
    "-----BEGIN PRIVATE KEY-----\n"
    "MC4CAQAwBQYDK2VuBCIEIHcHbQpzGKV9PBbBclGyZkXfTC+H68CZKrF3+6UduSwq\n"
    "-----END PRIVATE KEY-----\n";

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

/** Alice's key pair, made from her secret key. */
codecs::result<x25519::keypair> alice() {
    return crypto::decode<x25519::keypair>(formats::raw, test::from_hex(alice_secret));
}

/** An X25519 SPKI refused by crypto::decode with invalid_encoding. */
void spki_refused(std::vector<std::uint8_t> const& spki, char const* what) {
    auto const decoded = crypto::decode<x25519::public_key>(formats::spki, spki);
    if (!BOOST_TEST(!decoded.has_value() && decoded.error() == crypto::error::invalid_encoding)) {
        static_cast<void>(std::fprintf(stderr, "X25519 SPKI accepted: %s\n", what));
    }
}

/** An X25519 PKCS#8 refused by crypto::decode with invalid_encoding. */
void pkcs8_refused(std::vector<std::uint8_t> const& pkcs8, char const* what) {
    auto const decoded = crypto::decode<x25519::keypair>(formats::pkcs8, pkcs8);
    if (!BOOST_TEST(!decoded.has_value() && decoded.error() == crypto::error::invalid_encoding)) {
        static_cast<void>(std::fprintf(stderr, "X25519 PKCS#8 accepted: %s\n", what));
    }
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

/**
 * RFC 7748 section 6.1: Alice's secret key through raw and pkcs8, each giving her key pair, whose
 * public key is the section's, and which agrees with Bob's public key, through raw, on K; her
 * encodings are RFC 8410's layouts around her keys and OpenSSL's PEM texts.
 */
void rfc7748_keys() {
    auto const from_raw = alice();
    if (!BOOST_TEST(from_raw.has_value())) {
        return;
    }
    auto const public_key = from_raw->public_key();
    if (!BOOST_TEST(public_key.has_value())) {
        return;
    }
    BOOST_TEST(bytes_of(public_key->bytes()) == test::from_hex(alice_public));
    auto const raw = crypto::encode(formats::raw, *from_raw);
    BOOST_TEST(raw.has_value() && bytes_of(raw->view()) == test::from_hex(alice_secret));
    auto const pkcs8 = crypto::encode(formats::pkcs8, *from_raw);
    if (!BOOST_TEST(pkcs8.has_value())) {
        return;
    }
    BOOST_TEST_EQ(test::to_hex(pkcs8->view()),
                  std::string(pkcs8_prefix) + std::string(alice_secret));
    auto const spki = crypto::encode(formats::spki, *public_key);
    BOOST_TEST(spki.has_value() &&
               test::to_hex(spki->view()) == std::string(spki_prefix) + std::string(alice_public));
    auto const public_text = crypto::encode(formats::pem(formats::spki), *public_key);
    BOOST_TEST(public_text.has_value() && public_text->view() == alice_public_pem);
    auto const private_text = crypto::encode(formats::pem(formats::pkcs8), *from_raw);
    BOOST_TEST(private_text.has_value() && private_text->view() == alice_private_pem);

    auto const bob = crypto::decode<x25519::public_key>(formats::raw, test::from_hex(bob_public));
    auto const from_pkcs8 = crypto::decode<x25519::keypair>(formats::pkcs8, pkcs8->view());
    if (!BOOST_TEST(bob.has_value()) || !BOOST_TEST(from_pkcs8.has_value())) {
        return;
    }
    BOOST_TEST(from_pkcs8->public_key().has_value() && *from_pkcs8->public_key() == *public_key);
    for (auto const* pair : {&*from_raw, &*from_pkcs8}) {
        auto const shared = pair->agree(*bob);
        BOOST_TEST(shared.has_value() && test::to_hex(shared->bytes()) == shared_k);
    }
}

/**
 * Both bounds of every pair, through formats::max_encoded_size and formats::max_decode_input_size
 * (owner decision 23): equal today; the deferred PKCS#8 version 2 would make pkcs8's decode bound
 * 83. The PEM results' capacity is codecs' bound of the armor over every label, their exact size
 * RFC 7468's (design D4).
 */
void bounds() {
    using x25519::public_key;
    using key_pair = x25519::keypair;
    static_assert(formats::max_encoded_size<formats::raw_t<>, public_key> == 32);
    static_assert(formats::max_decode_input_size<formats::raw_t<>, public_key> == 32);
    static_assert(formats::max_encoded_size<formats::spki_t<>, public_key> == 44);
    static_assert(formats::max_decode_input_size<formats::spki_t<>, public_key> == 44);
    static_assert(formats::max_encoded_size<formats::raw_t<>, key_pair> == 32);
    static_assert(formats::max_decode_input_size<formats::raw_t<>, key_pair> == 32);
    static_assert(formats::max_encoded_size<formats::pkcs8_t, key_pair> == 48);
    static_assert(formats::max_decode_input_size<formats::pkcs8_t, key_pair> == 48);
    static_assert(formats::max_encoded_size<formats::pem_t<formats::spki_t<>>, public_key> == 221);
    static_assert(formats::max_encoded_size<formats::pem_t<formats::pkcs8_t>, key_pair> == 225);

    // The results: public bytes and text, secret bytes and text.
    using raw_public_result = decltype(crypto::encode(formats::raw, std::declval<public_key>()));
    static_assert(std::is_same_v<raw_public_result, codecs::result<codecs::bytes<32>>>);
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
    // R36: an SPKI decodes into the typed key, no longer into an array.
    using decoded_spki = decltype(crypto::decode<public_key>(
        formats::spki, std::declval<std::span<std::uint8_t const>>()));
    static_assert(std::is_same_v<decoded_spki, codecs::result<public_key>>);

    auto const pair = alice();
    if (!BOOST_TEST(pair.has_value())) {
        return;
    }
    auto const key = pair->public_key();
    BOOST_TEST(key.has_value() && codecs::encoded_size(formats::pem(formats::spki), *key) == 113);
    BOOST_TEST_EQ(codecs::encoded_size(formats::pem(formats::pkcs8), *pair), 119U);
}

/** The pairs refused by type: every private format on WebCrypto, and the pairs no list holds. */
void refused_pairs() {
    namespace detail = crypto::detail;
    using browser_pair = x25519::basic_keypair<stand_in_browser>;
    static_assert(detail::refusal_reason_v<formats::raw_t<>, browser_pair> ==
                  detail::refusal_reason::private_on_asynchronous);
    static_assert(detail::refusal_reason_v<formats::pkcs8_t, browser_pair> ==
                  detail::refusal_reason::private_on_asynchronous);
    static_assert(detail::refusal_reason_v<formats::pem_t<formats::pkcs8_t>, browser_pair> ==
                  detail::refusal_reason::private_on_asynchronous);
    static_assert(!detail::pair_accepted<false, formats::raw_t<>, browser_pair>());
    static_assert(!detail::pair_accepted<false, formats::pkcs8_t, browser_pair>());
    static_assert(!detail::pair_accepted<true, formats::pem_t<formats::pkcs8_t>, browser_pair>());
    static_assert(detail::pair_accepted<false, formats::pkcs8_t, x25519::keypair>());
    static_assert(detail::pair_accepted<true, formats::spki_t<>, x25519::public_key>());
    // The public key has no PKCS#8, the key pair no SPKI, neither a DER nor a point form.
    static_assert(!detail::pair_accepted<false, formats::pkcs8_t, x25519::public_key>());
    static_assert(!detail::pair_accepted<true, formats::spki_t<>, x25519::keypair>());
    static_assert(!detail::pair_accepted<false, formats::der_t, x25519::public_key>());
    static_assert(
        !detail::pair_accepted<false, formats::raw_t<formats::compressed_t>, x25519::public_key>());
}

// Every pair has the members, so that support/format_checks.hpp never skips them, and they are
// noexcept, as the verbs are on crypto's pairs.
namespace member_checks {
using crypto::test::has_members;
using x25519::keypair;
using x25519::public_key;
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
static_assert(noexcept(std::declval<public_key const&>().encode(formats::spki)));
static_assert(noexcept(public_key::decode(formats::spki, std::declval<bytes_input>())));
static_assert(noexcept(public_key::decode(formats::pem(formats::spki), std::string_view{})));
static_assert(noexcept(std::declval<keypair const&>().encode(formats::pem(formats::pkcs8))));
static_assert(noexcept(keypair::decode(formats::pkcs8, std::declval<bytes_input>())));
static_assert(noexcept(keypair::decode(formats::raw, std::declval<bytes_input>())));
}  // namespace member_checks

/**
 * Every form of every pair on Alice's key pair: the same encoding from crypto::encode,
 * codecs::encode, the members, the span form and codecs' token; the decodes; a short span refused
 * untouched; no heap; strict decoding of the DER; the private results secret.
 */
void every_form() {
    auto const key_pair = alice();
    if (!BOOST_TEST(key_pair.has_value())) {
        return;
    }
    auto const public_key = key_pair->public_key();
    if (!BOOST_TEST(public_key.has_value())) {
        return;
    }
    auto const secret_key = test::from_hex(alice_secret);
    auto const spki = test::from_hex(std::string(spki_prefix) + std::string(alice_public));
    auto const pkcs8 = test::from_hex(std::string(pkcs8_prefix) + std::string(alice_secret));
    crypto::test::check_every_form(formats::raw, *public_key, public_key->bytes());
    crypto::test::check_every_form(formats::spki, *public_key, spki);
    crypto::test::check_every_form(formats::pem(formats::spki), *public_key,
                                   bytes_of_text(alice_public_pem));
    crypto::test::check_every_form(formats::raw, *key_pair, secret_key);
    crypto::test::check_every_form(formats::pkcs8, *key_pair, pkcs8);
    crypto::test::check_every_form(formats::pem(formats::pkcs8), *key_pair,
                                   bytes_of_text(alice_private_pem));

    crypto::test::check_no_heap(formats::raw, *public_key);
    crypto::test::check_no_heap(formats::spki, *public_key);
    crypto::test::check_no_heap(formats::pem(formats::spki), *public_key);
    crypto::test::check_no_heap(formats::raw, *key_pair);
    crypto::test::check_no_heap(formats::pkcs8, *key_pair);
    crypto::test::check_no_heap(formats::pem(formats::pkcs8), *key_pair);

    crypto::test::check_strict<formats::spki_t<>, x25519::public_key>(formats::spki, spki);
    crypto::test::check_strict<formats::pkcs8_t, x25519::keypair>(formats::pkcs8, pkcs8);

    crypto::test::check_secret_result(formats::pkcs8, *key_pair);
    crypto::test::check_secret_result(formats::pem(formats::pkcs8), *key_pair);
    crypto::test::check_secret_result(formats::raw, *key_pair);
}

/** A key pair's raw is its secret() and from_secret under the format's name (design R2). */
void key_pair_raw() {
    auto const key_pair = x25519::keypair::generate();
    if (!BOOST_TEST(key_pair.has_value())) {
        return;
    }
    auto const encoded = crypto::encode(formats::raw, *key_pair);
    auto const secret_key = key_pair->secret();
    if (!BOOST_TEST(encoded.has_value()) || !BOOST_TEST(secret_key.has_value())) {
        return;
    }
    BOOST_TEST(std::ranges::equal(encoded->view(), secret_key->bytes()));
    auto const decoded = crypto::decode<x25519::keypair>(formats::raw, secret_key->bytes());
    BOOST_TEST(decoded.has_value() && decoded->public_key().has_value() &&
               *decoded->public_key() == *key_pair->public_key());
    // Another size is from_secret's refusal, and from_bytes'.
    auto const short_secret =
        crypto::decode<x25519::keypair>(formats::raw, std::span(secret_key->bytes()).first(31));
    BOOST_TEST(!short_secret.has_value() &&
               short_secret.error() == crypto::error::invalid_key_size);
    auto const key_bytes = key_pair->public_key()->bytes();
    auto const short_key =
        crypto::decode<x25519::public_key>(formats::raw, std::span(key_bytes).first(31));
    BOOST_TEST(!short_key.has_value() && short_key.error() == crypto::error::invalid_public_key);
}

/** The text of a JSON string. */
std::string text_of_json(json::value const& value) {
    return std::string(std::string_view(value.as_string()));
}

/** The tests of a Wycheproof file, read from the submodule; empty when it does not parse. */
json::value wycheproof_file(char const* path) {
    auto const document_text = test::read_file(std::string(WEBCPP_TEST_WYCHEPROOF) + path);
    boost::system::error_code parse_error;
    auto document = json::parse(document_text, parse_error);
    BOOST_TEST(!parse_error);
    return document;
}

/** How many cases of a Wycheproof file passed through, by result. */
struct case_counts {
    /** The cases marked valid. */
    std::size_t valid = 0;
    /** The cases marked acceptable. */
    std::size_t acceptable = 0;
    /** The cases marked invalid. */
    std::size_t invalid = 0;
};

/**
 * A valid or acceptable case, once both keys decoded: the key pair agrees with the public key on
 * the file's shared secret, or, where that is all zero (a public key of low order), refuses with
 * weak_public_key (ruling F24).
 */
bool agrees_as_the_file(x25519::keypair const& key_pair, x25519::public_key const& public_key,
                        std::string const& shared) {
    auto const agreed = key_pair.agree(public_key);
    if (shared == std::string(64, '0')) {
        return !agreed.has_value() && agreed.error() == crypto::error::weak_public_key;
    }
    return agreed.has_value() && test::to_hex(agreed->bytes()) == shared;
}

/**
 * Counts one case under its result; for an invalid one, checks that a key was refused and every
 * refusal is `invalid_encoding`; for the others, that both keys decoded, encode again to the
 * case's input and agree as the file says.
 */
template <class Input>
bool check_case(json::value const& test_case, Input const& public_input, Input const& private_input,
                case_counts& counts) {
    auto const result = text_of_json(test_case.at("result"));
    auto const shared = text_of_json(test_case.at("shared"));
    constexpr bool text = std::is_same_v<Input, std::string>;
    auto const public_format = [] {
        if constexpr (text) {
            return formats::pem(formats::spki);
        } else {
            return formats::spki;
        }
    }();
    auto const private_format = [] {
        if constexpr (text) {
            return formats::pem(formats::pkcs8);
        } else {
            return formats::pkcs8;
        }
    }();
    auto const public_key = crypto::decode<x25519::public_key>(public_format, public_input);
    auto const key_pair = crypto::decode<x25519::keypair>(private_format, private_input);
    if (result == "invalid") {
        ++counts.invalid;
        return (!public_key || !key_pair) &&
               (public_key || public_key.error() == crypto::error::invalid_encoding) &&
               (key_pair || key_pair.error() == crypto::error::invalid_encoding);
    }
    if (result == "valid") {
        ++counts.valid;
    } else if (result == "acceptable") {
        ++counts.acceptable;
    }
    if (!public_key || !key_pair) {
        return false;
    }
    auto const public_again = crypto::encode(public_format, *public_key);
    auto const private_again = crypto::encode(private_format, *key_pair);
    auto const same_input = [](auto const& encoded, Input const& input) {
        return encoded.has_value() && std::ranges::equal(encoded->view(), input);
    };
    return same_input(public_again, public_input) && same_input(private_again, private_input) &&
           agrees_as_the_file(*key_pair, *public_key, shared);
}

/**
 * Wycheproof's x25519_asn_test.json: each case's SPKI and PKCS#8 (ruling F24): 265 valid and 253
 * acceptable cases decode, encode again to the same bytes and agree on the file's shared secret,
 * or refuse a public key of low order with weak_public_key; the 19 invalid ones, another curve's
 * public key and a PKCS#8 without its inner OCTET STRING, are invalid_encoding.
 */
void wycheproof_asn() {
    auto const document = wycheproof_file("/testvectors_v1/x25519_asn_test.json");
    case_counts counts;
    for (auto const& group : document.at("testGroups").as_array()) {
        for (auto const& test_case : group.at("tests").as_array()) {
            auto const public_der = test::from_hex(text_of_json(test_case.at("public")));
            auto const private_der = test::from_hex(text_of_json(test_case.at("private")));
            if (!BOOST_TEST(check_case(test_case, public_der, private_der, counts))) {
                static_cast<void>(
                    std::fprintf(stderr, "x25519_asn_test.json case %lld\n",
                                 static_cast<long long>(test_case.at("tcId").as_int64())));
            }
        }
    }
    BOOST_TEST_EQ(counts.valid, 265U);
    BOOST_TEST_EQ(counts.acceptable, 253U);
    BOOST_TEST_EQ(counts.invalid, 19U);
}

/**
 * Wycheproof's x25519_pem_test.json: each case's public and private PEM, through pem(spki) and
 * pem(pkcs8), as wycheproof_asn: they decode, encode again to the same text and agree as the file
 * says. The file holds no invalid case.
 */
void wycheproof_pem() {
    auto const document = wycheproof_file("/testvectors_v1/x25519_pem_test.json");
    case_counts counts;
    for (auto const& group : document.at("testGroups").as_array()) {
        for (auto const& test_case : group.at("tests").as_array()) {
            auto const public_text = text_of_json(test_case.at("public"));
            auto const private_text = text_of_json(test_case.at("private"));
            if (!BOOST_TEST(check_case(test_case, public_text, private_text, counts))) {
                static_cast<void>(
                    std::fprintf(stderr, "x25519_pem_test.json case %lld\n",
                                 static_cast<long long>(test_case.at("tcId").as_int64())));
            }
        }
    }
    BOOST_TEST_EQ(counts.valid + counts.acceptable, 518U);
    BOOST_TEST_EQ(counts.invalid, 0U);
}

/** The constants of design D30: the 12 and 16 bytes before the key. */
void layouts() {
    std::array<std::uint8_t, 32> key{};
    for (std::size_t i = 0; i < key.size(); ++i) {
        key[i] = static_cast<std::uint8_t>(i);
    }
    std::string const key_hex = test::to_hex(key);
    auto const public_key = x25519::public_key::from_bytes(key);
    auto const pair = x25519::keypair::from_secret(key);
    if (!BOOST_TEST(public_key.has_value()) || !BOOST_TEST(pair.has_value())) {
        return;
    }
    auto const spki = crypto::encode(formats::spki, *public_key);
    BOOST_TEST(spki.has_value() &&
               test::to_hex(spki->view()) == std::string(spki_prefix) + key_hex);
    auto const pkcs8 = crypto::encode(formats::pkcs8, *pair);
    BOOST_TEST(pkcs8.has_value() &&
               test::to_hex(pkcs8->view()) == std::string(pkcs8_prefix) + key_hex);
}

/** A public key through its SPKI and its PEM, and back, by the members. */
void public_key_round_trip(x25519::public_key const& public_key) {
    auto const spki = public_key.encode(formats::spki);
    if (BOOST_TEST(spki.has_value())) {
        auto const decoded = x25519::public_key::decode(formats::spki, spki->view());
        BOOST_TEST(decoded.has_value() && *decoded == public_key);
    }
    auto const text = public_key.encode(formats::pem(formats::spki));
    if (BOOST_TEST(text.has_value())) {
        auto const decoded = x25519::public_key::decode(formats::pem(formats::spki), text->view());
        BOOST_TEST(decoded.has_value() && *decoded == public_key);
    }
}

/** Whether `decoded` has `public_key` and agrees with `peer` on `agreed`. */
bool agrees_again(codecs::result<x25519::keypair> const& decoded,
                  x25519::public_key const& public_key, x25519::public_key const& peer,
                  std::span<std::uint8_t const> agreed) {
    if (!decoded || !decoded->public_key() || *decoded->public_key() != public_key) {
        return false;
    }
    auto const agreed_again = decoded->agree(peer);
    return agreed_again.has_value() && std::ranges::equal(agreed_again->bytes(), agreed);
}

/**
 * A generated key pair through its SPKI, its PKCS#8 and their PEM, and back, by the free verbs and
 * by the members; the decoded key pair agrees with a peer as the first does.
 */
void round_trip() {
    auto const pair = x25519::keypair::generate();
    auto const peer = x25519::keypair::generate();
    if (!BOOST_TEST(pair.has_value()) || !BOOST_TEST(peer.has_value())) {
        return;
    }
    auto const public_key = pair->public_key();
    auto const peer_public = peer->public_key();
    if (!BOOST_TEST(public_key.has_value()) || !BOOST_TEST(peer_public.has_value())) {
        return;
    }
    public_key_round_trip(*public_key);
    auto const text = pair->encode(formats::pem(formats::pkcs8));
    auto const pkcs8 = crypto::encode(formats::pkcs8, *pair);
    auto const agreed = pair->agree(*peer_public);
    if (!BOOST_TEST(text.has_value()) || !BOOST_TEST(pkcs8.has_value()) ||
        !BOOST_TEST(agreed.has_value())) {
        return;
    }
    BOOST_TEST(agrees_again(x25519::keypair::decode(formats::pem(formats::pkcs8), text->view()),
                            *public_key, *peer_public, agreed->bytes()));
    BOOST_TEST(agrees_again(crypto::decode<x25519::keypair>(formats::pkcs8, pkcs8->view()),
                            *public_key, *peer_public, agreed->bytes()));
}

void round_trips() {
    for (int round = 0; round < 64; ++round) {
        round_trip();
    }
}

/** The bytes of a value's encoding, as a vector the malformed cases change. */
template <class Format, class Value>
std::vector<std::uint8_t> encoded_bytes(Format const& format, Value const& value) {
    auto const encoded = crypto::encode(format, value);
    BOOST_TEST(encoded.has_value());
    return encoded ? bytes_of(encoded->view()) : std::vector<std::uint8_t>{};
}

/** Ed25519's SPKI and PKCS#8 of the same bytes, given to X25519's decoders. */
void other_curve_refused(std::array<std::uint8_t, 32> const& key) {
    auto const ed_public = ed25519::public_key::from_bytes(key);
    auto const ed_pair = ed25519::keypair::from_secret(key);
    if (!BOOST_TEST(ed_public.has_value()) || !BOOST_TEST(ed_pair.has_value())) {
        return;
    }
    spki_refused(encoded_bytes(formats::spki, *ed_public), "Ed25519's OID");
    pkcs8_refused(encoded_bytes(formats::pkcs8, *ed_pair), "Ed25519's OID");
}

void malformed_der() {
    std::array<std::uint8_t, 32> key{};
    key.fill(0x42);
    auto const public_key = x25519::public_key::from_bytes(key);
    auto const pair = x25519::keypair::from_secret(key);
    if (!BOOST_TEST(public_key.has_value()) || !BOOST_TEST(pair.has_value())) {
        return;
    }
    std::vector<std::uint8_t> const spki = encoded_bytes(formats::spki, *public_key);
    std::vector<std::uint8_t> const pkcs8 = encoded_bytes(formats::pkcs8, *pair);
    BOOST_TEST(crypto::decode<x25519::public_key>(formats::spki, spki).has_value());
    BOOST_TEST(crypto::decode<x25519::keypair>(formats::pkcs8, pkcs8).has_value());

    other_curve_refused(key);

    // A trailing byte, one byte short, and nothing.
    auto longer = spki;
    longer.push_back(0);
    spki_refused(longer, "a trailing byte");
    spki_refused({spki.begin(), spki.end() - 1}, "a byte short");
    spki_refused({}, "nothing");
    longer = pkcs8;
    longer.push_back(0);
    pkcs8_refused(longer, "a trailing byte");
    pkcs8_refused({pkcs8.begin(), pkcs8.end() - 1}, "a byte short");
    pkcs8_refused({}, "nothing");

    // The outer SEQUENCE's length in long form (30 81 2a), which BER allows and DER does not.
    auto long_spki = spki;
    long_spki[1] = 0x81;
    long_spki.insert(long_spki.begin() + 2, 0x2a);
    spki_refused(long_spki, "a length in long form");
    auto long_pkcs8 = pkcs8;
    long_pkcs8[1] = 0x81;
    long_pkcs8.insert(long_pkcs8.begin() + 2, 0x2e);
    pkcs8_refused(long_pkcs8, "a length in long form");

    // PKCS#8 version 2 (RFC 5958's OneAsymmetricKey with the public key, [1] IMPLICIT): 30 51, 83
    // bytes, the size design's "Deferred: PKCS#8 v2" gives, past today's decode bound.
    auto version2 = pkcs8;
    version2[1] = 0x51;
    version2[4] = 0x01;
    version2.insert(version2.end(), {0x81, 0x21, 0x00});
    auto const public_bytes = pair->public_key()->bytes();
    version2.insert(version2.end(), public_bytes.begin(), public_bytes.end());
    BOOST_TEST_EQ(version2.size(), 83U);
    pkcs8_refused(version2, "PKCS#8 version 2 with the public key");
    auto version1_marked_2 = pkcs8;
    version1_marked_2[4] = 0x01;
    pkcs8_refused(version1_marked_2, "PKCS#8 marked version 2 without the public key");

    // X448's OID (1.3.101.111), in each.
    auto x448_spki = spki;
    x448_spki[8] = 0x6f;
    spki_refused(x448_spki, "X448's OID");
    auto x448_pkcs8 = pkcs8;
    x448_pkcs8[11] = 0x6f;
    pkcs8_refused(x448_pkcs8, "X448's OID");

    // Each byte of each prefix changed.
    for (std::size_t at = 0; at < 12; ++at) {
        auto changed = spki;
        changed[at] ^= 0x01U;
        spki_refused(changed, "an SPKI prefix byte changed");
    }
    for (std::size_t at = 0; at < 16; ++at) {
        auto changed = pkcs8;
        changed[at] ^= 0x01U;
        pkcs8_refused(changed, "a PKCS#8 prefix byte changed");
    }
}

/**
 * PEM as Windows and OpenSSL's tools write it (Review Focus 1): CRLF line ends and no final line
 * feed decode to the key, through codecs' armor; explanatory text before BEGIN, as `openssl pkey
 * -text` prints it, is codecs' invalid_prefix, never a key.
 */
void pem_variants() {
    auto const expected = alice();
    if (!BOOST_TEST(expected.has_value())) {
        return;
    }
    auto const expected_public = expected->public_key();
    auto const same_key = [&](codecs::result<x25519::keypair> const& decoded) {
        return decoded.has_value() && decoded->public_key().has_value() &&
               *decoded->public_key() == *expected_public;
    };
    auto const without_final_line_feed = alice_private_pem.substr(0, alice_private_pem.size() - 1);
    BOOST_TEST(same_key(crypto::decode<x25519::keypair>(
        formats::pem(formats::pkcs8), replaced(alice_private_pem, "\n", "\r\n"))));
    BOOST_TEST(same_key(
        crypto::decode<x25519::keypair>(formats::pem(formats::pkcs8), without_final_line_feed)));
    BOOST_TEST(same_key(crypto::decode<x25519::keypair>(
        formats::pem(formats::pkcs8), replaced(without_final_line_feed, "\n", "\r\n"))));
    auto const public_crlf = crypto::decode<x25519::public_key>(
        formats::pem(formats::spki), replaced(alice_public_pem, "\n", "\r\n"));
    BOOST_TEST(public_crlf.has_value() && *public_crlf == *expected_public);

    std::string const explained = "X25519 Private-Key:\npriv:\n    77:07:6d:0a:73:18:a5:7d\n" +
                                  std::string(alice_private_pem);
    auto const refused = crypto::decode<x25519::keypair>(formats::pem(formats::pkcs8), explained);
    BOOST_TEST(!refused.has_value() && refused.error() == codecs::error::invalid_prefix);
    std::string const explained_public = "X25519 Public-Key:\n" + std::string(alice_public_pem);
    auto const refused_public =
        crypto::decode<x25519::public_key>(formats::pem(formats::spki), explained_public);
    BOOST_TEST(!refused_public.has_value() &&
               refused_public.error() == codecs::error::invalid_prefix);
    // The other label is the armor's refusal too.
    auto const other_label =
        crypto::decode<x25519::keypair>(formats::pem(formats::pkcs8), alice_public_pem);
    BOOST_TEST(!other_label.has_value() && other_label.error() == codecs::error::invalid_prefix);
}

/**
 * A moved-from key pair and a span too short as well: the value codecs give the value's fault
 * first, as codecs orders an encode's; codecs' buffer form, which checks the exact size before it
 * calls them, refuses the size first. Nothing is written either way.
 */
void moved_from_short_spans(x25519::keypair const& source) {
    std::array<std::uint8_t, 48> pkcs8_out{};
    pkcs8_out.fill(untouched_byte);
    std::array<std::uint8_t, 32> raw_out{};
    raw_out.fill(untouched_byte);
    using raw_codec = codecs::value_codec<formats::raw_t<>, x25519::keypair>;
    using pkcs8_codec = codecs::value_codec<formats::pkcs8_t, x25519::keypair>;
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
    auto moved = alice();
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
    x25519::keypair const& source = *moved;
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

}  // namespace

int main() {
    rfc7748_keys();
    bounds();
    refused_pairs();
    every_form();
    key_pair_raw();
    wycheproof_asn();
    wycheproof_pem();
    layouts();
    round_trips();
    malformed_der();
    pem_variants();
    moved_from_key_pair();
    return test::exit_status(boost::report_errors());
}
