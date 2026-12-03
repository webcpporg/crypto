// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// The vocabulary of crypto::formats (design D1, R23, R25): each format tag is a codecs::format
// named whatever its point form, made by naming it and from no braces; raw and spki take a point
// form, spki not the x-only one; pem takes spki (any form) or pkcs8 and gives codecs' basic_armor
// with the inner format's label in its type (one-verb's D3); the one list, detail::all_formats,
// holds the six base forms, from which detail::is_format_v and detail::base_format_t derive.
// test/messages/pem_of_der and pem_of_raw stop a pem of another format, and
// test/messages/format_without_header a format named without this header.

#include <webcpp/crypto/formats.hpp>
#include <webcpp/test/exit_status.hpp>

#include <webcpp/codecs.hpp>
#include <webcpp/codecs/armor.hpp>

#include <boost/core/lightweight_test.hpp>

#include <string_view>
#include <type_traits>

namespace codecs = webcpp::codecs;
namespace formats = webcpp::crypto::formats;
namespace detail = webcpp::crypto::detail;

namespace probes {

// A function that takes a tag by value, declared only: the probe below never evaluates a call. It
// is in a named namespace, as the unused-template check reads an unnamed one as the file's alone.
template <class Tag>
void take_tag(Tag);

// Whether `{}` makes a `Tag` where one is expected: it does not for a tag whose default
// constructor is explicit.
template <class Tag>
concept from_braces = requires { take_tag<Tag>({}); };

// Whether the format `Format` takes the point form `Form`.
template <class Format, class Form>
concept takes_form = requires(Format format, Form form) { format(form); };

}  // namespace probes

namespace {

using probes::from_braces;
using probes::takes_form;

// Each base form is a codecs::format: copyable, with a name.
static_assert(codecs::format<formats::raw_t<>>);
static_assert(codecs::format<formats::spki_t<>>);
static_assert(codecs::format<formats::pkcs8_t>);
static_assert(codecs::format<formats::der_t>);
static_assert(codecs::format<formats::pem_t<formats::spki_t<>>>);
static_assert(codecs::format<formats::pem_t<formats::pkcs8_t>>);

// The names, the same whatever the form (design R25).
static_assert(formats::raw_t<>::name == "raw");
static_assert(formats::raw_t<formats::compressed_t>::name == "raw");
static_assert(formats::spki_t<>::name == "spki");
static_assert(formats::spki_t<formats::compressed_t>::name == "spki");
static_assert(formats::pkcs8_t::name == "pkcs8");
static_assert(formats::der_t::name == "der");

// The objects, and the point forms raw and spki take.
static_assert(std::is_same_v<decltype(formats::raw), formats::raw_t<> const>);
static_assert(std::is_same_v<decltype(formats::spki), formats::spki_t<> const>);
static_assert(std::is_same_v<decltype(formats::pkcs8), formats::pkcs8_t const>);
static_assert(std::is_same_v<decltype(formats::der), formats::der_t const>);
static_assert(std::is_same_v<formats::raw_t<>, formats::raw_t<formats::default_form_t>>);
static_assert(std::is_same_v<decltype(formats::raw(formats::compressed)),
                             formats::raw_t<formats::compressed_t>>);
static_assert(std::is_same_v<decltype(formats::raw(formats::uncompressed)),
                             formats::raw_t<formats::uncompressed_t>>);
static_assert(
    std::is_same_v<decltype(formats::raw(formats::xonly)), formats::raw_t<formats::xonly_t>>);
static_assert(std::is_same_v<decltype(formats::spki(formats::compressed)),
                             formats::spki_t<formats::compressed_t>>);
static_assert(std::is_same_v<decltype(formats::spki(formats::uncompressed)),
                             formats::spki_t<formats::uncompressed_t>>);
static_assert(takes_form<formats::raw_t<>, formats::xonly_t>);
static_assert(!takes_form<formats::spki_t<>, formats::xonly_t>);
static_assert(!takes_form<formats::raw_t<>, int>);
static_assert(!takes_form<formats::spki_t<>, formats::der_t>);

// The explicit default constructors (design R25): a tag is made by its name, never by `{}`.
static_assert(std::is_default_constructible_v<formats::raw_t<>>);
static_assert(std::is_default_constructible_v<formats::spki_t<>>);
static_assert(std::is_default_constructible_v<formats::pkcs8_t>);
static_assert(std::is_default_constructible_v<formats::der_t>);
static_assert(!from_braces<formats::raw_t<>>);
static_assert(!from_braces<formats::raw_t<formats::compressed_t>>);
static_assert(!from_braces<formats::spki_t<>>);
static_assert(!from_braces<formats::pkcs8_t>);
static_assert(!from_braces<formats::der_t>);
static_assert(!from_braces<formats::default_form_t>);
static_assert(!from_braces<formats::compressed_t>);
static_assert(!from_braces<formats::uncompressed_t>);
static_assert(!from_braces<formats::xonly_t>);
static_assert(!from_braces<formats::pem_builder_t>);

// pem: codecs' armor whose label is in its type, the inner format's, over the inner format.
static_assert(
    std::is_same_v<decltype(formats::pem(formats::spki)),
                   codecs::over<codecs::formats::basic_armor<detail::pem_label<formats::spki_t<>>>,
                                formats::spki_t<>>>);
static_assert(std::is_same_v<decltype(formats::pem(formats::spki(formats::compressed))),
                             formats::pem_t<formats::spki_t<formats::compressed_t>>>);
static_assert(
    std::is_same_v<decltype(formats::pem(formats::pkcs8)), formats::pem_t<formats::pkcs8_t>>);

// The one list and what derives from it.
static_assert(
    std::is_same_v<
        detail::all_formats,
        codecs::format_list<formats::raw_t<>, formats::spki_t<>, formats::pkcs8_t, formats::der_t,
                            formats::pem_t<formats::spki_t<>>, formats::pem_t<formats::pkcs8_t>>>);
static_assert(detail::is_format_v<formats::raw_t<>>);
static_assert(detail::is_format_v<formats::spki_t<>>);
static_assert(detail::is_format_v<formats::pkcs8_t>);
static_assert(detail::is_format_v<formats::der_t>);
static_assert(detail::is_format_v<formats::pem_t<formats::spki_t<>>>);
static_assert(detail::is_format_v<formats::pem_t<formats::pkcs8_t>>);
static_assert(detail::is_format_v<formats::raw_t<formats::compressed_t>>);
static_assert(detail::is_format_v<formats::spki_t<formats::compressed_t>>);
static_assert(detail::is_format_v<formats::pem_t<formats::spki_t<formats::compressed_t>>>);
static_assert(!detail::is_format_v<int>);
static_assert(!detail::is_format_v<codecs::formats::armor_t>);
static_assert(!detail::is_format_v<formats::compressed_t>);
static_assert(
    std::is_same_v<detail::base_format_t<formats::raw_t<formats::xonly_t>>, formats::raw_t<>>);
static_assert(std::is_same_v<detail::base_format_t<formats::spki_t<formats::compressed_t>>,
                             formats::spki_t<>>);
static_assert(
    std::is_same_v<detail::base_format_t<formats::pem_t<formats::spki_t<formats::compressed_t>>>,
                   formats::pem_t<formats::spki_t<>>>);
static_assert(std::is_same_v<detail::base_format_t<formats::pkcs8_t>, formats::pkcs8_t>);
static_assert(detail::known_formats_v<detail::all_formats>);
static_assert(!detail::known_formats_v<codecs::format_list<formats::raw_t<formats::compressed_t>>>);
static_assert(!detail::known_formats_v<codecs::format_list<int>>);

// The labels, taken from the inner format (design R23), in the armor's type (one-verb's D3).
static_assert(detail::pem_label<formats::spki_t<>>::value == "PUBLIC KEY");
static_assert(detail::pem_label<formats::spki_t<formats::compressed_t>>::value == "PUBLIC KEY");
static_assert(detail::pem_label<formats::pkcs8_t>::value == "PRIVATE KEY");

/** The armor of each PEM format holds the inner format's label, in its type. */
void labels_follow_the_inner_format() {
    using public_armor = decltype(formats::pem(formats::spki).outer);
    using compressed_armor = decltype(formats::pem(formats::spki(formats::compressed)).outer);
    using private_armor = decltype(formats::pem(formats::pkcs8).outer);
    static_assert(
        std::is_same_v<public_armor,
                       codecs::formats::basic_armor<detail::pem_label<formats::spki_t<>>>>);
    static_assert(std::is_same_v<compressed_armor, codecs::formats::basic_armor<detail::pem_label<
                                                       formats::spki_t<formats::compressed_t>>>>);
    static_assert(
        std::is_same_v<private_armor,
                       codecs::formats::basic_armor<detail::pem_label<formats::pkcs8_t>>>);
    // The armor's typed decode gives the label of its type.
    auto const parts = codecs::decode<codecs::formats::armor_parts>(
        formats::pem(formats::pkcs8).outer,
        std::string_view{"-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n"});
    if (BOOST_TEST(parts.has_value())) {
        BOOST_TEST(parts->label.view() == std::string_view{"PRIVATE KEY"});
    }
    static_assert(formats::pem_t<formats::spki_t<>>::name == "armor over spki");
}

}  // namespace

int main() {
    labels_follow_the_inner_format();
    return webcpp::test::exit_status(boost::report_errors());
}
