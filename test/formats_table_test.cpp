// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// The table of the valid pairs (design D4; the spec's scenario "A list in one place"): every format
// of detail::all_formats, each with every point form it takes, over every type of the table,
// through codecs' own concepts, codecs::encodable and codecs::decodable, which crypto's
// declaration to codecs governs (one-verb's D2): a composition under base64 converts exactly as its
// inner format does, an armor over raw or der likewise (codecs' R20), codecs' armor_t over spki or
// pkcs8, and basic_armor of the other key's label, never (R5), and hex no type (R4); then against
// doc/tables/crypto.json's `formats` section, read at run time: its list is all_formats's, in its
// order, its types are these, in this order, and each type's pairs are exactly the ones it has, a
// pair marked `encode_only` having no decode, one marked `secret` giving codecs' secret results,
// and the size of each binary pair being its max_encoded_size (a range's last number for `der`).
// The guide's table, doc/generated/formats.adoc, is generate.py's from the same section, which
// refuses a list that is not formats.hpp's: the table, the list and the types cannot drift apart
// unseen. A sample of each type is encoded in each of its pairs, its size the cell's (DER's
// shortest, r and s of 1, its range's first number; a PEM's RFC 7468's count of its inner pair's).
// The key pairs are on a synchronous backend (BearSSL, libsodium, libsecp256k1): one whose keys
// live in WebCrypto has no private format (design D7, formats_asynchronous_test.cpp). It prints
// each type's pairs as it finds them. Each PEM pair's default result is exact (one-verb's D3,
// Review Focus 3), full for the pair's longest PEM, and formats::pem(F) is a pem_t<F> whose armor's
// label is detail::pem_label<F>::value.

#include <webcpp/codecs.hpp>
#include <webcpp/codecs/armor.hpp>
#include <webcpp/codecs/base64.hpp>
#include <webcpp/codecs/hex.hpp>
#include <webcpp/crypto/backends/bearssl.hpp>
#include <webcpp/crypto/backends/secp256k1.hpp>
#include <webcpp/crypto/backends/sodium.hpp>
#include <webcpp/crypto/curves/ed25519.hpp>
#include <webcpp/crypto/curves/ed25519/formats.hpp>
#include <webcpp/crypto/curves/p256.hpp>
#include <webcpp/crypto/curves/p256/formats.hpp>
#include <webcpp/crypto/curves/secp256k1.hpp>
#include <webcpp/crypto/curves/secp256k1/formats.hpp>
#include <webcpp/crypto/curves/x25519.hpp>
#include <webcpp/crypto/curves/x25519/formats.hpp>
#include <webcpp/crypto/formats.hpp>
#include <webcpp/test/exit_status.hpp>

#include "support/test_data.hpp"

#include <boost/core/lightweight_test.hpp>
#include <boost/json.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <iostream>
#include <string>
#include <string_view>
#include <type_traits>
#include <utility>
#include <vector>

namespace {

namespace codecs = webcpp::codecs;
namespace crypto = webcpp::crypto;
namespace curves = crypto::curves;
namespace detail = crypto::detail;
namespace formats = crypto::formats;
namespace json = boost::json;

/** A point form as a pair's spelling writes it: nothing for the default form. */
template <class Form>
constexpr std::string_view form_name{};

template <>
constexpr std::string_view form_name<formats::compressed_t> = "compressed";

template <>
constexpr std::string_view form_name<formats::uncompressed_t> = "uncompressed";

template <>
constexpr std::string_view form_name<formats::xonly_t> = "xonly";

/** `base`, or `base(form)` for a form that is not the default. */
std::string with_form(std::string_view base, std::string_view form) {
    std::string text(base);
    if (!form.empty()) {
        text.append("(").append(form).append(")");
    }
    return text;
}

/**
 * A format as crypto.json spells it: `raw`, `raw(compressed)`, `pkcs8`, `pem(spki(compressed))`.
 *
 * @tparam Format The format's type.
 */
template <class Format>
struct spelling;

/** `raw`, with its form. */
template <class Form>
struct spelling<formats::raw_t<Form>> {
    static std::string text() { return with_form(formats::raw_t<Form>::name, form_name<Form>); }
};

/** `spki`, with its form. */
template <class Form>
struct spelling<formats::spki_t<Form>> {
    static std::string text() { return with_form(formats::spki_t<Form>::name, form_name<Form>); }
};

/** `pkcs8`. */
template <>
struct spelling<formats::pkcs8_t> {
    static std::string text() { return std::string(formats::pkcs8_t::name); }
};

/** `der`. */
template <>
struct spelling<formats::der_t> {
    static std::string text() { return std::string(formats::der_t::name); }
};

/** The PEM of its inner format. */
template <class Inner>
struct spelling<formats::pem_t<Inner>> {
    static std::string text() { return "pem(" + spelling<Inner>::text() + ")"; }
};

/**
 * The formats a format of the list stands for with every point form: `raw`, `spki` and the PEM of
 * `spki` with each of the four forms, any other format alone.
 *
 * @tparam Format A format of `detail::all_formats`.
 */
template <class Format>
struct variants_of {
    using type = codecs::format_list<Format>;
};

/** The point forms of design D1, the default first. */
template <template <class> class Formed>
using every_form =
    codecs::format_list<Formed<formats::default_form_t>, Formed<formats::compressed_t>,
                        Formed<formats::uncompressed_t>, Formed<formats::xonly_t>>;

/** `spki` of a form under PEM. */
template <class Form>
using pem_spki = formats::pem_t<formats::spki_t<Form>>;

template <>
struct variants_of<formats::raw_t<>> {
    using type = every_form<formats::raw_t>;
};

template <>
struct variants_of<formats::spki_t<>> {
    using type = every_form<formats::spki_t>;
};

template <>
struct variants_of<formats::pem_t<formats::spki_t<>>> {
    using type = every_form<pem_spki>;
};

/** What a type does with one format. */
struct found_pair {
    std::string spelling;
    bool encodes = false;
    bool decodes = false;
    bool secret = false;
    std::size_t max_encoded_size = 0;
    std::size_t encoded_size = 0;
};

/** A format's value, as a program makes it: `pem(inner)` names its label; any other is `{}`. */
template <class Format>
struct made {
    static Format format() { return Format{}; }
};

/** A PEM, configured with its inner format's label. */
template <class Inner>
struct made<formats::pem_t<Inner>> {
    static formats::pem_t<Inner> format() { return formats::pem(Inner{}); }
};

/** 32 bytes of one value: a valid secret key on every curve here. */
std::array<std::uint8_t, 32> filled(std::uint8_t value) {
    std::array<std::uint8_t, 32> bytes{};
    bytes.fill(value);
    return bytes;
}

/**
 * A signature of `Size` bytes whose r and s are 1, so that its DER is the shortest, 8 bytes (a
 * recoverable signature's id 0).
 */
template <class Signature>
Signature shortest_signature() {
    std::array<std::uint8_t, Signature::size> bytes{};
    bytes[31] = 1;
    bytes[63] = 1;
    return Signature::from_bytes(bytes).value();
}

/** A key pair of `Keypair` made from 32 bytes. */
template <class Keypair>
Keypair key_pair_of() {
    return Keypair::from_secret(filled(0x11)).value();
}

/** One value of each type of the table, to encode in each of its formats. */
template <class Value>
Value sample() {
    if constexpr (requires { typename Value::public_key_type; }) {
        return key_pair_of<Value>();
    } else if constexpr (std::is_same_v<Value, curves::ed25519::public_key>) {
        return key_pair_of<curves::ed25519::basic_keypair<crypto::backends::sodium>>()
            .public_key()
            .value();
    } else if constexpr (std::is_same_v<Value, curves::x25519::public_key>) {
        return key_pair_of<curves::x25519::basic_keypair<crypto::backends::sodium>>()
            .public_key()
            .value();
    } else if constexpr (std::is_same_v<
                             Value, curves::p256::basic_public_key<crypto::backends::bearssl>>) {
        return key_pair_of<curves::p256::basic_keypair<crypto::backends::bearssl>>()
            .public_key()
            .value();
    } else if constexpr (std::is_same_v<Value, curves::secp256k1::public_key>) {
        return key_pair_of<curves::secp256k1::keypair>().public_key().value();
    } else if constexpr (std::is_same_v<Value, curves::secp256k1::xonly_public_key>) {
        return key_pair_of<curves::secp256k1::keypair>().xonly_public_key().value();
    } else {
        return shortest_signature<Value>();
    }
}

/** Whether `Value`'s value codec of `Format` is secret (codecs: false when it says nothing). */
template <class Format, class Value>
constexpr bool secret_codec() noexcept {
    if constexpr (requires { codecs::value_codec<Format, Value>::secret; }) {
        return codecs::value_codec<Format, Value>::secret;
    } else {
        return false;
    }
}

/** Whether `Format` is a PEM of crypto's, `formats::pem_t<Inner>`. */
template <class Format>
constexpr bool is_pem = false;

template <class Inner>
constexpr bool is_pem<formats::pem_t<Inner>> = true;

/**
 * The label a `basic_armor` over `Format`, a DER format of a key, must not carry: the other key
 * format's.
 */
template <class Format>
using other_label =
    std::conditional_t<std::is_same_v<Format, formats::pkcs8_t>,
                       detail::pem_label<formats::spki_t<>>, detail::pem_label<formats::pkcs8_t>>;

/**
 * The compositions of `Format` on `Value`, through codecs' concepts, which crypto's declaration
 * governs: under base64 the pair converts exactly as `Format` does (codecs' R20); under codecs'
 * armor_t, an armor over a DER format of a key (spki, pkcs8) never converts and one over any other
 * converts as `Format` does (R5); a basic_armor of the other key format's label never converts, and
 * one of its own label's value, its base form's label type, converts as `Format` does. A PEM is not
 * composed again.
 */
template <class Format, class Value>
constexpr void check_compositions() {
    constexpr bool encodes = codecs::encodable<Value, Format>;
    constexpr bool decodes = codecs::decodable<Value, Format>;
    if constexpr (!is_pem<Format>) {
        using under_base64 = codecs::over<codecs::formats::base64_t, Format>;
        static_assert(codecs::encodable<Value, under_base64> == encodes);
        static_assert(codecs::decodable<Value, under_base64> == decodes);
        using under_armor = codecs::over<codecs::formats::armor_t, Format>;
        if constexpr (detail::is_pem_inner_v<Format>) {
            static_assert(!codecs::encodable<Value, under_armor>);
            static_assert(!codecs::decodable<Value, under_armor>);
            using under_other_label =
                codecs::over<codecs::formats::basic_armor<other_label<Format>>, Format>;
            static_assert(!codecs::encodable<Value, under_other_label>);
            static_assert(!codecs::decodable<Value, under_other_label>);
            // A basic_armor whose label's value is the inner format's composes, its form's label
            // type or its base form's.
            using under_base_label = codecs::over<
                codecs::formats::basic_armor<detail::pem_label<detail::base_format_t<Format>>>,
                Format>;
            static_assert(codecs::encodable<Value, under_base_label> == encodes);
            static_assert(codecs::decodable<Value, under_base_label> == decodes);
        } else {
            static_assert(codecs::encodable<Value, under_armor> == encodes);
            static_assert(codecs::decodable<Value, under_armor> == decodes);
        }
    }
}

/**
 * `Value` with `Format`: codecs' concepts, its compositions, and what an encodable pair states.
 */
template <class Format, class Value>
found_pair probe(Value const& value) {
    constexpr bool encodes = codecs::encodable<Value, Format>;
    constexpr bool decodes = codecs::decodable<Value, Format>;
    check_compositions<Format, Value>();
    found_pair pair{spelling<Format>::text(), encodes, decodes};
    if constexpr (encodes) {
        pair.secret = secret_codec<Format, Value>();
        pair.max_encoded_size = formats::max_encoded_size<Format, Value>;
        auto const encoded = codecs::encode(made<Format>::format(), value);
        BOOST_TEST(encoded.has_value());
        pair.encoded_size = encoded ? encoded->size() : 0;
    }
    return pair;
}

/** Each pair `Value` has among `Formats`, in their order. */
template <class Value, class... Formats>
void probe_each(codecs::format_list<Formats...> /*formats*/, Value const& value,
                std::vector<found_pair>& found) {
    (
        [&found, &value] {
            auto pair = probe<Formats, Value>(value);
            if (pair.encodes || pair.decodes) {
                found.push_back(std::move(pair));
            }
        }(),
        ...);
}

/** Every pair `Value` has: each format of `detail::all_formats` with each of its point forms. */
template <class Value, class... Formats>
std::vector<found_pair> pairs_of(codecs::format_list<Formats...> /*all*/) {
    // A format that is not crypto's converts no type of crypto's (one-verb's R4).
    static_assert(!codecs::encodable<Value, codecs::formats::hex_t>);
    static_assert(!codecs::decodable<Value, codecs::formats::hex_t>);
    std::vector<found_pair> found;
    auto const value = sample<Value>();
    (probe_each<Value>(typename variants_of<Formats>::type{}, value, found), ...);
    return found;
}

/** The spelling of each format of `detail::all_formats`, in its order. */
template <class... Formats>
std::vector<std::string> spelled_list(codecs::format_list<Formats...> /*all*/) {
    return {spelling<Formats>::text()...};
}

/** The first number of a size: 8 of "8 to 72", 65 of 65; 0 when it holds none. */
std::size_t smallest_of(json::value const& size) {
    if (auto const* number = size.if_int64()) {
        return static_cast<std::size_t>(*number);
    }
    auto const* text = size.if_string();
    std::size_t value = 0;
    for (char const digit : text == nullptr ? std::string_view{} : std::string_view(*text)) {
        if (digit < '0' || digit > '9') {
            break;
        }
        value = (value * 10) + static_cast<std::size_t>(digit - '0');
    }
    return value;
}

/** RFC 7468's characters of the PEM of `der_size` bytes under `label`, lines of 64 ended by LF. */
std::size_t pem_size(std::size_t der_size, std::string_view label) {
    std::size_t const characters = 4 * ((der_size + 2) / 3);
    std::size_t const lines = (characters + 63) / 64;
    std::string_view const begin = "-----BEGIN ";
    std::string_view const end = "-----END ";
    std::string_view const close = "-----\n";
    return begin.size() + label.size() + close.size() + characters + lines + end.size() +
           label.size() + close.size();
}

/** The last number of a size: 72 of "8 to 72", 65 of 65; 0 when it holds none. */
std::size_t largest_of(json::value const& size) {
    if (auto const* number = size.if_int64()) {
        return static_cast<std::size_t>(*number);
    }
    auto const* text = size.if_string();
    if (text == nullptr) {
        return 0;
    }
    std::string_view const view(*text);
    auto const last = view.find_last_of(' ');
    std::size_t value = 0;
    for (char const digit : view.substr(last == std::string_view::npos ? 0 : last + 1)) {
        if (digit < '0' || digit > '9') {
            return 0;
        }
        value = (value * 10) + static_cast<std::size_t>(digit - '0');
    }
    return value;
}

/** Whether entry's member key is the JSON true. */
bool flag(json::object const& entry, std::string_view key) {
    auto const* value = entry.if_contains(key);
    return value != nullptr && value->is_bool() && value->get_bool();
}

/**
 * A pair's sizes against its cell: a binary pair's `max_encoded_size` is the cell's (a range's
 * last number), and so is the sample's encoding, which for `der` is the shortest, the range's
 * first number; a PEM has no size in crypto.json, generate.py computing RFC 7468's from its inner
 * pair's, which the sample's encoding must have.
 */
void check_size(found_pair const& pair, json::object const& listed, json::object const& pairs) {
    if (auto const* size = listed.if_contains("size")) {
        BOOST_TEST_EQ(largest_of(*size), pair.max_encoded_size);
        BOOST_TEST_EQ(smallest_of(*size), pair.encoded_size);
        return;
    }
    BOOST_TEST(pair.spelling.starts_with("pem(") && pair.spelling.ends_with(')'));
    std::string const inner = pair.spelling.substr(4, pair.spelling.size() - 5);
    auto const* inner_value = pairs.if_contains(inner);
    auto const* inner_pair = inner_value == nullptr ? nullptr : inner_value->if_object();
    auto const* inner_size = inner_pair == nullptr ? nullptr : inner_pair->if_contains("size");
    if (!BOOST_TEST(inner_size != nullptr)) {
        return;
    }
    std::string_view const label = inner.starts_with("spki") ? "PUBLIC KEY" : "PRIVATE KEY";
    BOOST_TEST_EQ(pem_size(smallest_of(*inner_size), label), pair.encoded_size);
}

/** The pairs `found` against crypto.json's `pairs` of the type `name`: each listed, as it is. */
void check_found(std::string_view name, std::vector<found_pair> const& found,
                 json::object const& pairs) {
    for (auto const& pair : found) {
        auto const* listed_value = pairs.if_contains(pair.spelling);
        auto const* listed = listed_value == nullptr ? nullptr : listed_value->if_object();
        if (listed == nullptr) {
            BOOST_ERROR("a pair crypto.json does not list");
            std::cerr << name << " has " << pair.spelling << ", which crypto.json does not list\n";
            continue;
        }
        BOOST_TEST(pair.encodes);
        BOOST_TEST_EQ(flag(*listed, "encode_only"), !pair.decodes);
        BOOST_TEST_EQ(flag(*listed, "secret"), pair.secret);
        check_size(pair, *listed, pairs);
    }
}

/** crypto.json's `pairs` of the type `name` against the pairs `found`: none it does not have. */
void check_listed(std::string_view name, std::vector<found_pair> const& found,
                  json::object const& pairs) {
    for (auto const& listed : pairs) {
        bool const has = std::ranges::any_of(
            found, [&listed](found_pair const& pair) { return pair.spelling == listed.key(); });
        if (!has) {
            BOOST_ERROR("a pair the type does not have");
            std::cerr << "crypto.json lists " << std::string_view(listed.key()) << " on " << name
                      << ", which it does not have\n";
        }
    }
}

/**
 * `Value`'s pairs against its row of crypto.json, `entry`: the same type name, the same pairs, each
 * with its direction, its secrecy and, for a binary format, its size. It prints them.
 */
template <class Value>
void check_type(std::string_view name, json::value const& entry) {
    auto const found = pairs_of<Value>(detail::all_formats{});
    std::cout << name << ':';
    for (auto const& pair : found) {
        std::cout << ' ' << pair.spelling << (pair.decodes ? "" : " (encode only)")
                  << (pair.secret ? " (secret)" : "");
    }
    std::cout << '\n';
    auto const* row = entry.if_object();
    if (!BOOST_TEST(row != nullptr)) {
        return;
    }
    auto const* type = row->if_contains("type");
    BOOST_TEST(type != nullptr && type->is_string() && type->get_string() == name);
    auto const* pairs_value = row->if_contains("pairs");
    auto const* pairs = pairs_value == nullptr ? nullptr : pairs_value->if_object();
    if (!BOOST_TEST(pairs != nullptr)) {
        return;
    }
    check_found(name, found, *pairs);
    check_listed(name, found, *pairs);
}

/** A type of the table and its row's name. */
template <class Value>
struct row {
    std::string_view name;
};

/** Every type of the table, in crypto.json's order, against its `types`. */
template <class... Values>
void check_types(json::array const& types, row<Values>... rows) {
    BOOST_TEST_EQ(types.size(), sizeof...(Values));
    std::size_t index = 0;
    (
        [&] {
            if (index < types.size()) {
                check_type<Values>(rows.name, types[index]);
            }
            ++index;
        }(),
        ...);
}

/**
 * `formats::pem(inner)` is a `pem_t<Inner>`, codecs' basic_armor of `detail::pem_label<Inner>`
 * over `Inner`, whose label is `label` (one-verb's D3).
 */
template <class Inner>
void check_pem_type(Inner inner, std::string_view label) {
    using made_type = decltype(formats::pem(inner));
    static_assert(std::is_same_v<made_type, formats::pem_t<Inner>>);
    static_assert(std::is_same_v<
                  made_type,
                  codecs::over<codecs::formats::basic_armor<detail::pem_label<Inner>>, Inner>>);
    static_assert(std::is_same_v<decltype(made_type::outer),
                                 codecs::formats::basic_armor<detail::pem_label<Inner>>>);
    BOOST_TEST(detail::pem_label<Inner>::value == label);
}

/**
 * A PEM pair's default result is `Expected`, codecs' exact capacity for the pair's longest PEM
 * (one-verb's D3, Review Focus 3), and `value`'s PEM, the pair's longest, fills it.
 */
template <class Expected, std::size_t Size, class Format, class Value>
void check_capacity(Format const& format, Value const& value) {
    auto const encoded = codecs::encode(format, value);
    static_assert(std::is_same_v<typename decltype(encoded)::value_type, Expected>);
    if (BOOST_TEST(encoded.has_value())) {
        BOOST_TEST_EQ(encoded->size(), Size);
    }
}

/** Every PEM pair's default result: its exact capacity, full. */
void pem_capacities() {
    check_pem_type(formats::spki, "PUBLIC KEY");
    check_pem_type(formats::spki(formats::compressed), "PUBLIC KEY");
    check_pem_type(formats::spki(formats::uncompressed), "PUBLIC KEY");
    check_pem_type(formats::pkcs8, "PRIVATE KEY");

    auto const pem_spki_format = formats::pem(formats::spki);
    auto const pem_compressed = formats::pem(formats::spki(formats::compressed));
    auto const pem_pkcs8_format = formats::pem(formats::pkcs8);
    check_capacity<codecs::text<113>, 113>(pem_spki_format, sample<curves::ed25519::public_key>());
    check_capacity<codecs::secret_text<119>, 119>(
        pem_pkcs8_format, sample<curves::ed25519::basic_keypair<crypto::backends::sodium>>());
    check_capacity<codecs::text<113>, 113>(pem_spki_format, sample<curves::x25519::public_key>());
    check_capacity<codecs::secret_text<119>, 119>(
        pem_pkcs8_format, sample<curves::x25519::basic_keypair<crypto::backends::sodium>>());
    auto const p256_key = sample<curves::p256::basic_public_key<crypto::backends::bearssl>>();
    check_capacity<codecs::text<178>, 178>(pem_spki_format, p256_key);
    check_capacity<codecs::text<134>, 134>(pem_compressed, p256_key);
    // The base form's label type over the compressed form writes the same PEM (one-verb's R5).
    using base_label_over_compressed =
        codecs::over<codecs::formats::basic_armor<detail::pem_label<formats::spki_t<>>>,
                     formats::spki_t<formats::compressed_t>>;
    auto const by_base_label = codecs::encode(
        base_label_over_compressed{{}, formats::spki(formats::compressed)}, p256_key);
    auto const by_pem = codecs::encode(pem_compressed, p256_key);
    BOOST_TEST(by_base_label.has_value() && by_pem.has_value() &&
               by_base_label->view() == by_pem->view());
    check_capacity<codecs::secret_text<241>, 241>(
        pem_pkcs8_format, sample<curves::p256::basic_keypair<crypto::backends::bearssl>>());
    auto const secp256k1_key = sample<curves::secp256k1::public_key>();
    check_capacity<codecs::text<174>, 174>(pem_spki_format, secp256k1_key);
    check_capacity<codecs::text<130>, 130>(pem_compressed, secp256k1_key);
    check_capacity<codecs::secret_text<237>, 237>(
        pem_pkcs8_format, sample<curves::secp256k1::basic_keypair<crypto::backends::secp256k1>>());
}

}  // namespace

int main() {
    pem_capacities();
    boost::system::error_code error;
    auto const document =
        json::parse(webcpp::test::read_file(WEBCPP_TEST_CRYPTO_TABLES "/crypto.json"), error);
    if (!BOOST_TEST(!error)) {
        return webcpp::test::exit_status(boost::report_errors());
    }
    auto const* section = document.as_object().if_contains("formats");
    if (!BOOST_TEST(section != nullptr && section->is_object())) {
        return webcpp::test::exit_status(boost::report_errors());
    }

    // The list is all_formats's, in its order.
    std::vector<std::string> listed;
    if (auto const* list = section->as_object().if_contains("list");
        list != nullptr && list->is_array()) {
        for (auto const& name : list->get_array()) {
            listed.emplace_back(name.is_string() ? std::string_view(name.get_string()) : "");
        }
    }
    auto const compiled = spelled_list(detail::all_formats{});
    BOOST_TEST(listed == compiled);
    std::cout << "detail::all_formats:";
    for (auto const& name : compiled) {
        std::cout << ' ' << name;
    }
    std::cout << '\n';

    auto const* types = section->as_object().if_contains("types");
    if (!BOOST_TEST(types != nullptr && types->is_array())) {
        return webcpp::test::exit_status(boost::report_errors());
    }
    using secp256k1_keypair = curves::secp256k1::basic_keypair<crypto::backends::secp256k1>;
    check_types(
        types->get_array(), row<curves::ed25519::public_key>{"ed25519::public_key"},
        row<curves::x25519::public_key>{"x25519::public_key"},
        row<curves::p256::basic_public_key<crypto::backends::bearssl>>{"p256::basic_public_key<B>"},
        row<curves::secp256k1::public_key>{"secp256k1::public_key"},
        row<curves::secp256k1::xonly_public_key>{"secp256k1::xonly_public_key"},
        row<curves::ed25519::basic_keypair<crypto::backends::sodium>>{"ed25519::basic_keypair<B>"},
        row<curves::x25519::basic_keypair<crypto::backends::sodium>>{"x25519::basic_keypair<B>"},
        row<curves::p256::basic_keypair<crypto::backends::bearssl>>{"p256::basic_keypair<B>"},
        row<secp256k1_keypair>{"secp256k1::basic_keypair<B>"},
        row<curves::p256::ecdsa_signature>{"p256::ecdsa_signature"},
        row<curves::secp256k1::ecdsa_signature>{"secp256k1::ecdsa_signature"},
        row<curves::secp256k1::recoverable_signature>{"secp256k1::recoverable_signature"},
        row<curves::secp256k1::schnorr_signature>{"secp256k1::schnorr_signature"},
        row<curves::ed25519::signature>{"ed25519::signature"});
    return webcpp::test::exit_status(boost::report_errors());
}
