// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// The room for JWK (design D1, R17): a text format of the tests' own, the stand-in of
// support/formats_toy.hpp, added to a copy of the library's one list, goes through crypto::encode
// and crypto::decode, which give codecs' text result and take a std::string_view, with no change to
// either; over the toy key's list with the stand-in added, crypto's check accepts it and still
// refuses der, as it does on the toy key's own list.

#include "support/formats_toy.hpp"

#include <webcpp/codecs.hpp>
#include <webcpp/crypto/error.hpp>
#include <webcpp/crypto/formats.hpp>
#include <webcpp/test/exit_status.hpp>

#include <boost/core/lightweight_test.hpp>

#include <array>
#include <cstdint>
#include <string>
#include <string_view>
#include <type_traits>

namespace crypto = webcpp::crypto;
namespace codecs = webcpp::codecs;
namespace formats = webcpp::crypto::formats;
namespace detail = webcpp::crypto::detail;
using webcpp::crypto::test::all_formats_with_stand_in;
using webcpp::crypto::test::stand_in_text_t;
using webcpp::crypto::test::toy_key;

namespace {

/** The toy key's list with the stand-in added, as a type that had a JWK would list it. */
using toy_key_formats_with_stand_in =
    webcpp::crypto::test::appended<detail::formats_of_t<toy_key>, stand_in_text_t>::type;

// The copy holds the library's six formats and the stand-in; the library's own list is unchanged.
static_assert(
    std::is_same_v<all_formats_with_stand_in,
                   detail::format_list<formats::raw_t<>, formats::spki_t<>, formats::pkcs8_t,
                                       formats::der_t, formats::pem_t<formats::spki_t<>>,
                                       formats::pem_t<formats::pkcs8_t>, stand_in_text_t>>);
static_assert(detail::in_list_v<stand_in_text_t, all_formats_with_stand_in>);
static_assert(!detail::in_list_v<stand_in_text_t, detail::all_formats>);
static_assert(!detail::is_format_v<stand_in_text_t>);

// crypto's check over the list with the stand-in: the stand-in is no refusal, der still is.
static_assert(!detail::format_refused<stand_in_text_t, toy_key, toy_key_formats_with_stand_in>);
static_assert(detail::format_refused<formats::der_t, toy_key, toy_key_formats_with_stand_in>);
static_assert(detail::format_refused<formats::der_t, toy_key, detail::formats_of_t<toy_key>>);
static_assert(!detail::format_refused<formats::spki_t<>, toy_key, toy_key_formats_with_stand_in>);

// codecs' concepts and results take the stand-in as they take crypto's formats.
static_assert(codecs::format<stand_in_text_t>);
static_assert(codecs::encodable<toy_key, stand_in_text_t>);
static_assert(codecs::decodable<toy_key, stand_in_text_t>);
static_assert(formats::max_encoded_size<stand_in_text_t, toy_key> == 16);
static_assert(formats::max_decode_input_size<stand_in_text_t, toy_key> == 16);

/** The stand-in through crypto's verbs, which give codecs' text result and take a text. */
void through_the_verbs() {
    toy_key const key{std::array<std::uint8_t, 8>{0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08}};
    auto const encoded = crypto::encode(webcpp::crypto::test::stand_in_text, key);
    static_assert(std::is_same_v<decltype(encoded)::value_type, codecs::text<16>>);
    if (BOOST_TEST(encoded.has_value())) {
        BOOST_TEST(encoded->view() == std::string_view{"0102030405060708"});
    }
    std::string appended = "jwk: ";
    auto const token = crypto::encode(webcpp::crypto::test::stand_in_text, key,
                                      codecs::tokens::append_to(appended));
    BOOST_TEST(token.has_value());
    BOOST_TEST_EQ(appended, std::string{"jwk: 0102030405060708"});

    auto const decoded = crypto::decode<toy_key>(webcpp::crypto::test::stand_in_text,
                                                 std::string_view{"0102030405060708"});
    if (BOOST_TEST(decoded.has_value())) {
        BOOST_TEST(*decoded == key);
    }
    BOOST_TEST(crypto::decode<toy_key>(webcpp::crypto::test::stand_in_text,
                                       std::string_view{"010203040506070G"})
                   .error() == crypto::error::invalid_encoding);
    BOOST_TEST(crypto::decode<toy_key>(webcpp::crypto::test::stand_in_text,
                                       std::string_view{"01020304050607"})
                   .error() == crypto::error::invalid_encoding);
}

}  // namespace

int main() {
    through_the_verbs();
    return webcpp::test::exit_status(boost::report_errors());
}
