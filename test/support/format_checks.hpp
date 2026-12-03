// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// The generic checks of a pair of a format and a value type, which the formats test of each curve
// calls (design D2, D11, R18 to R20, R34, R35): every form gives the same encoding, decoding gives
// the value back, a short span is refused untouched (check_every_form); nothing is allocated
// (check_no_heap); every change of a valid encoding is refused or is the encoding of what it
// decodes to (check_strict); a private result is a secret type, move-only and wiped when moved from
// (check_secret_result); the pair's decode bound is its acceptance contract, its largest valid
// input decoding on every path and one byte more codecs' input_too_long (check_largest_input,
// one-verb's R9). The checks every curve's key pairs and keys share follow: a DER's framing
// refused, each case's error derived from its length against the pair's decode bound
// (check_der_framing, expected_error), a PEM as Windows and OpenSSL's tools write it
// (check_pem_variants), the label a PEM is read and written with (check_pem_labels), and a
// moved-from key pair given to every private format (check_moved_from_key_pair), with the small
// helpers they need (bytes_of, all_untouched, replaced, encoded_bytes). A program that includes
// this header is built with WEBCPP_SECURE_TEST_WIPE_RECORD, and includes it once: it defines the
// allocation counter (support/counting.hpp) and the wipe record (support/wipe_record.hpp).

#ifndef WEBCPP_TEST_CRYPTO_SUPPORT_FORMAT_CHECKS_HPP
#define WEBCPP_TEST_CRYPTO_SUPPORT_FORMAT_CHECKS_HPP

#include "counting.hpp"
#include "wipe_record.hpp"

#include <webcpp/codecs.hpp>
#include <webcpp/codecs/armor.hpp>
#include <webcpp/crypto/formats.hpp>

#include <boost/core/lightweight_test.hpp>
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

namespace webcpp::crypto::test {

/** The byte an output is filled with before a call, which a refusal must leave in every place. */
inline constexpr std::uint8_t untouched_byte = 0xa5;

/** The character a text output is filled with before a call, as `untouched_byte`. */
inline constexpr char untouched_char = '#';

/** Whether every byte of a buffer is still `untouched_byte`. */
inline bool all_untouched(std::span<std::uint8_t const> out) {
    return std::ranges::all_of(out, [](std::uint8_t held) { return held == untouched_byte; });
}

/** Whether every character of a buffer is still `untouched_char`. */
inline bool all_untouched(std::span<char const> out) {
    return std::ranges::all_of(out, [](char held) { return held == untouched_char; });
}

/** The elements of a range, bytes or the characters of a text, as bytes. */
template <class Range>
std::vector<std::uint8_t> bytes_of(Range const& range) {
    std::vector<std::uint8_t> out;
    out.reserve(std::ranges::size(range));
    for (auto const element : range) {
        out.push_back(static_cast<std::uint8_t>(element));
    }
    return out;
}

/** The text with every occurrence of `from` replaced by `to`. */
inline std::string replaced(std::string_view text, std::string_view from, std::string_view to) {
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

/** The bytes of a value's encoding, as a vector a malformed case changes; empty on a refusal. */
template <class Format, class Value>
std::vector<std::uint8_t> encoded_bytes(Format const& format, Value const& value) {
    auto const encoding = crypto::encode(format, value);
    BOOST_TEST(encoding.has_value());
    return encoding ? bytes_of(encoding->view()) : std::vector<std::uint8_t>{};
}

/** Whether the value codec of `Format` and `Value` writes bytes, rather than text. */
template <class Format, class Value>
inline constexpr bool writes_bytes =
    codecs::value_codec<Format, Value>::output == codecs::output_kind::bytes;

/** The element the pair's encoding is made of: `std::uint8_t`, or `char` for a text. */
template <class Format, class Value>
using element_of = std::conditional_t<writes_bytes<Format, Value>, std::uint8_t, char>;

/** The container `codecs::tokens::append_to` takes for the pair's encoding. */
template <class Format, class Value>
using appended_container_of =
    std::conditional_t<writes_bytes<Format, Value>, std::vector<std::uint8_t>, std::string>;

/** The input the pair's decode takes: bytes, or a text. */
template <class Format, class Value>
using input_of = std::conditional_t<writes_bytes<Format, Value>, std::span<std::uint8_t const>,
                                    std::string_view>;

/**
 * Whether `Value` has the member forms, `value.encode(format)` and `Value::decode` of the pair's
 * input kind alone: a curve's members have deduced return types, whose bodies the check
 * instantiates, so that a PEM's decode is never asked of bytes.
 */
template <class Format, class Value>
concept has_members =
    requires(Format const& format, Value const& value, input_of<Format, Value> const& input) {
        value.encode(format);
        Value::decode(format, input);
    };

/** Whether the elements of `actual` are, one by one, the bytes `expected`. */
template <class Range>
bool same_bytes(Range const& actual, std::span<std::uint8_t const> expected) {
    return std::ranges::equal(actual, expected, [](auto element, std::uint8_t byte) {
        return static_cast<std::uint8_t>(element) == byte;
    });
}

/** `encoding` as the pair's decode takes it: the bytes, or a text of the same characters. */
template <class Format, class Value>
auto as_input(std::span<std::uint8_t const> encoding) {
    if constexpr (writes_bytes<Format, Value>) {
        return encoding;
    } else {
        // The bytes of a text are its characters.
        return std::string_view(reinterpret_cast<char const*>(encoding.data()), encoding.size());
    }
}

/**
 * Checks that `crypto::encode`, `codecs::encode` and the member, when the type has it, give
 * `expected`.
 */
template <class Format, class Value>
void check_default_results(Format const& format, Value const& value,
                           std::span<std::uint8_t const> expected) {
    auto const free_form = crypto::encode(format, value);
    if (BOOST_TEST(free_form.has_value())) {
        BOOST_TEST(same_bytes(free_form->view(), expected));
    }
    auto const codecs_form = codecs::encode(format, value);
    if (BOOST_TEST(codecs_form.has_value())) {
        BOOST_TEST(same_bytes(codecs_form->view(), expected));
    }
    if constexpr (has_members<Format, Value>) {
        auto const member_form = value.encode(format);
        if (BOOST_TEST(member_form.has_value())) {
            BOOST_TEST(same_bytes(member_form->view(), expected));
        }
    }
}

/**
 * Checks that the span form and `codecs::tokens::append_to` give `expected`, and that a span one
 * element short is `codecs::error::output_too_small`, written nowhere.
 */
template <class Format, class Value>
void check_caller_outputs(Format const& format, Value const& value,
                          std::span<std::uint8_t const> expected) {
    using element = element_of<Format, Value>;
    constexpr std::size_t capacity = formats::max_encoded_size<Format, Value>;

    std::array<element, capacity> buffer{};
    auto const written = crypto::encode(format, value, std::span<element>(buffer));
    if (BOOST_TEST(written.has_value()) && BOOST_TEST_EQ(*written, expected.size())) {
        BOOST_TEST(same_bytes(std::span(buffer).first(*written), expected));
    }

    // The container holds an element already: the encoding is appended after it.
    constexpr auto marker = static_cast<element>(0x3e);
    appended_container_of<Format, Value> appended(1, marker);
    auto const token_form = crypto::encode(format, value, codecs::tokens::append_to(appended));
    if (BOOST_TEST(token_form.has_value()) && BOOST_TEST_EQ(appended.size(), expected.size() + 1)) {
        BOOST_TEST(appended.front() == marker);
        BOOST_TEST(same_bytes(std::span(appended).subspan(1), expected));
    }

    if (expected.empty()) {
        return;
    }
    constexpr auto untouched = static_cast<element>(0xa5);
    std::array<element, capacity> short_buffer{};
    short_buffer.fill(untouched);
    auto const short_written =
        crypto::encode(format, value, std::span<element>(short_buffer).first(expected.size() - 1));
    if (BOOST_TEST(!short_written.has_value())) {
        BOOST_TEST(short_written.error() == codecs::error::output_too_small);
    }
    BOOST_TEST(std::ranges::all_of(short_buffer, [&](element held) { return held == untouched; }));
}

/** Checks that `decoded` holds a value that encodes to `expected` again. */
template <class Format, class Value>
void check_encodes_back(Format const& format, codecs::result<Value> const& decoded,
                        std::span<std::uint8_t const> expected) {
    if (!BOOST_TEST(decoded.has_value())) {
        return;
    }
    auto const again = crypto::encode(format, *decoded);
    if (BOOST_TEST(again.has_value())) {
        BOOST_TEST(same_bytes(again->view(), expected));
    }
}

/**
 * Checks that `crypto::encode` of `value` in `format`, `codecs::encode`, the member when the type
 * has it, the span form and `codecs::tokens::append_to` give `expected`; that `crypto::decode`
 * (and the member) of `expected` gives a value that encodes to it again; and that a span one
 * element short is `codecs::error::output_too_small`, written nowhere.
 */
template <class Format, class Value>
void check_every_form(Format const& format, Value const& value,
                      std::span<std::uint8_t const> expected) {
    check_default_results(format, value, expected);
    check_caller_outputs(format, value, expected);
    check_encodes_back(format, crypto::decode<Value>(format, as_input<Format, Value>(expected)),
                       expected);
    if constexpr (has_members<Format, Value>) {
        check_encodes_back(format, Value::decode(format, as_input<Format, Value>(expected)),
                           expected);
    }
}

/**
 * Checks that `crypto::encode` of `value` in `format`, the span form, and `crypto::decode` of the
 * encoding allocate nothing: the counter of support/counting.hpp is unchanged.
 */
template <class Format, class Value>
void check_no_heap(Format const& format, Value const& value) {
    using element = element_of<Format, Value>;
    std::array<element, formats::max_encoded_size<Format, Value>> buffer{};

    std::size_t const before = webcpp::test::allocations();
    auto const encoded = crypto::encode(format, value);
    auto const written = crypto::encode(format, value, std::span<element>(buffer));
    std::size_t const after_encode = webcpp::test::allocations();
    BOOST_TEST_EQ(after_encode, before);
    if (!BOOST_TEST(encoded.has_value()) || !BOOST_TEST(written.has_value())) {
        return;
    }

    auto const bytes = std::span(buffer).first(*written);
    std::size_t const before_decode = webcpp::test::allocations();
    if constexpr (writes_bytes<Format, Value>) {
        auto const decoded = crypto::decode<Value>(format, std::span<std::uint8_t const>(bytes));
        std::size_t const after_decode = webcpp::test::allocations();
        BOOST_TEST_EQ(after_decode, before_decode);
        BOOST_TEST(decoded.has_value());
    } else {
        auto const decoded =
            crypto::decode<Value>(format, std::string_view(bytes.data(), bytes.size()));
        std::size_t const after_decode = webcpp::test::allocations();
        BOOST_TEST_EQ(after_decode, before_decode);
        BOOST_TEST(decoded.has_value());
    }
}

/**
 * Checks that every change of one byte of `valid`, to each of the 255 other values, and every
 * truncation of it, is refused by `crypto::decode<Value>`, or decodes to a value that encodes back
 * to the changed input: no two encodings decode to one value.
 */
template <class Format, class Value>
void check_strict(Format const& format, std::span<std::uint8_t const> valid) {
    auto const decodes_back = [&](std::span<std::uint8_t const> changed) {
        auto const decoded = crypto::decode<Value>(format, as_input<Format, Value>(changed));
        if (!decoded) {
            return true;
        }
        auto const again = crypto::encode(format, *decoded);
        return again.has_value() && same_bytes(again->view(), changed);
    };
    std::vector<std::uint8_t> changed(valid.begin(), valid.end());
    for (std::size_t index = 0; index < changed.size(); ++index) {
        std::uint8_t const original = changed[index];
        for (unsigned delta = 1; delta < 256; ++delta) {
            changed[index] = static_cast<std::uint8_t>(original + delta);
            BOOST_TEST(decodes_back(changed));
        }
        changed[index] = original;
    }
    for (std::size_t size = 0; size < valid.size(); ++size) {
        BOOST_TEST(decodes_back(valid.first(size)));
    }
}

/** Whether `T` is one of codecs' fixed secret results, `secret_bytes<N>` or `secret_text<N>`. */
template <class T>
inline constexpr bool is_secret_result = false;

/** A secret bytes result. */
template <std::size_t N>
inline constexpr bool is_secret_result<codecs::secret_bytes<N>> = true;

/** A secret text result. */
template <std::size_t N>
inline constexpr bool is_secret_result<codecs::secret_text<N>> = true;

/**
 * Checks that `crypto::encode` of `value` in `format`, a private format, gives a
 * `codecs::secret_bytes<N>` or `codecs::secret_text<N>`, which is not copy-constructible, and whose
 * storage, its whole capacity, secure's wipe record sees erased when it is moved from.
 */
template <class Format, class Value>
void check_secret_result(Format const& format, Value const& value) {
    auto encoded = crypto::encode(format, value);
    using result_type = decltype(encoded)::value_type;
    static_assert(is_secret_result<result_type>);
    static_assert(!std::is_copy_constructible_v<result_type>);
    if (!BOOST_TEST(encoded.has_value())) {
        return;
    }
    void const* const storage = encoded->view().data();
    webcpp::test::clear_wipes();
    result_type const moved_to = std::move(*encoded);
    BOOST_TEST(webcpp::test::wiped(storage, result_type::capacity()));
    BOOST_TEST(moved_to.size() > 0U);
    webcpp::test::clear_wipes();
}

/**
 * Checks that `crypto::decode<Value>` refuses `encoding` with `expected`, and names `what` on
 * the error stream when it does not.
 */
template <class Value, class Format>
void check_refused(Format const& format, std::span<std::uint8_t const> encoding,
                   boost::system::error_code expected, char const* what) {
    auto const decoded = crypto::decode<Value>(format, encoding);
    if (!BOOST_TEST(!decoded.has_value() && decoded.error() == expected)) {
        static_cast<void>(std::fprintf(stderr, "accepted, or refused otherwise: %s\n", what));
    }
}

/**
 * The error `crypto::decode<Value>` gives for a refused input of `size` bytes in `Format`: codecs'
 * input_too_long past the pair's decode bound, before the value codec reads a byte (owner decision
 * 29), else `within_bound`, the value codec's own.
 */
template <class Format, class Value>
boost::system::error_code expected_error(std::size_t size, boost::system::error_code within_bound) {
    if (size > formats::max_decode_input_size<Format, Value>) {
        return codecs::error::input_too_long;
    }
    return within_bound;
}

/**
 * Checks that `Value::decode(format, input)` gives what `expected` takes, when `Value` has the
 * member decode for the input; nothing otherwise.
 */
template <class Value, class Format, class Input, class Expected>
void check_member_decode(Format const& format, Input const& input, Expected const& expected) {
    if constexpr (requires { Value::decode(format, input); }) {
        BOOST_TEST(expected(Value::decode(format, input)));
    }
}

/**
 * Checks the pair's acceptance contract (one-verb's R9): `largest`, exactly
 * `formats::max_decode_input_size<Format, Value>` bytes, decodes through `crypto::decode`,
 * `codecs::decode` and the member, and, for `spki` and `pkcs8`, as the payload of `pem(format)`
 * through `codecs::decode` and the member; `largest` with one byte appended is codecs'
 * input_too_long on every one of those paths.
 */
template <class Format, class Value>
void check_largest_input(Format format, std::span<std::uint8_t const> largest) {
    BOOST_TEST_EQ(largest.size(), (formats::max_decode_input_size<Format, Value>));
    std::vector<std::uint8_t> longer(largest.begin(), largest.end());
    longer.push_back(0);
    std::span<std::uint8_t const> const past(longer);
    auto const decodes = [](auto const& decoded) { return decoded.has_value(); };
    auto const too_long = [](auto const& decoded) {
        return !decoded.has_value() && decoded.error() == codecs::error::input_too_long;
    };

    BOOST_TEST(decodes(crypto::decode<Value>(format, largest)));
    BOOST_TEST(decodes(codecs::decode<Value>(format, largest)));
    check_member_decode<Value>(format, largest, decodes);
    BOOST_TEST(too_long(crypto::decode<Value>(format, past)));
    BOOST_TEST(too_long(codecs::decode<Value>(format, past)));
    check_member_decode<Value>(format, past, too_long);

    if constexpr (crypto::detail::is_pem_inner_v<Format>) {
        auto const pem = formats::pem(format);
        auto const armored = [](std::span<std::uint8_t const> der) {
            auto const text =
                codecs::encode(codecs::formats::armor(crypto::detail::pem_label<Format>::value),
                               der, codecs::tokens::return_string);
            BOOST_TEST(text.has_value());
            return text ? *text : std::string{};
        };
        std::string const largest_text = armored(largest);
        std::string const past_text = armored(past);
        BOOST_TEST(decodes(codecs::decode<Value>(pem, std::string_view{largest_text})));
        check_member_decode<Value>(pem, std::string_view{largest_text}, decodes);
        BOOST_TEST(too_long(codecs::decode<Value>(pem, std::string_view{past_text})));
        check_member_decode<Value>(pem, std::string_view{past_text}, too_long);
    }
}

/**
 * Checks that a DER whose framing is changed is refused by `crypto::decode<Value>`: `valid`, which
 * decodes, with a byte after it, a byte short, nothing, its outer SEQUENCE's length in long form
 * (which BER allows and DER does not; `valid` is shorter than 128 bytes), and each of its first
 * `prefix_size` bytes changed. Each case's error is `expected` within the pair's decode bound and
 * codecs' input_too_long past it (`expected_error`).
 */
template <class Value, class Format>
void check_der_framing(Format const& format, std::span<std::uint8_t const> valid,
                       std::size_t prefix_size, boost::system::error_code expected) {
    auto const refused = [&](std::span<std::uint8_t const> input, char const* what) {
        check_refused<Value>(format, input, expected_error<Format, Value>(input.size(), expected),
                             what);
    };
    BOOST_TEST(crypto::decode<Value>(format, valid).has_value());
    std::vector<std::uint8_t> longer(valid.begin(), valid.end());
    longer.push_back(0);
    refused(longer, "a trailing byte");
    refused(valid.first(valid.size() - 1), "a byte short");
    refused({}, "nothing");
    if (BOOST_TEST(valid.size() >= 2 && valid[1] < 0x80U)) {
        std::vector<std::uint8_t> long_form(valid.begin(), valid.end());
        long_form[1] = 0x81;
        long_form.insert(long_form.begin() + 2, valid[1]);
        refused(long_form, "a length in long form");
    }
    for (std::size_t at = 0; at < prefix_size; ++at) {
        std::vector<std::uint8_t> changed(valid.begin(), valid.end());
        changed[at] ^= 0x01U;
        refused(changed, "a prefix byte changed");
    }
}

/**
 * PEM as Windows and OpenSSL's tools write it (Review Focus 1): `text`, a valid PEM in `format`,
 * with CRLF line ends, without its final line feed, and both, decodes to a value `same` takes;
 * `explanation` before BEGIN, as `openssl pkey -text` prints it, is codecs' invalid_prefix, never
 * a value.
 */
template <class Value, class Format, class Same>
void check_pem_variants(Format const& format, std::string_view text, std::string_view explanation,
                        Same const& same) {
    std::string_view const without_final_line_feed = text.substr(0, text.size() - 1);
    BOOST_TEST(same(crypto::decode<Value>(format, replaced(text, "\n", "\r\n"))));
    BOOST_TEST(same(crypto::decode<Value>(format, without_final_line_feed)));
    BOOST_TEST(
        same(crypto::decode<Value>(format, replaced(without_final_line_feed, "\n", "\r\n"))));
    std::string const explained = std::string(explanation) + std::string(text);
    auto const refused = crypto::decode<Value>(format, explained);
    BOOST_TEST(!refused.has_value() && refused.error() == codecs::error::invalid_prefix);
}

/**
 * Checks that `text` relabelled `CERTIFICATE` or `EC PRIVATE KEY` (in place of `label`) is
 * codecs' invalid_prefix when `format` decodes it into a `Value`.
 */
template <class Value, class Format>
void check_other_labels_refused(Format const& format, std::string_view text,
                                std::string_view label) {
    for (std::string_view const other : {"CERTIFICATE", "EC PRIVATE KEY"}) {
        auto const relabelled = crypto::decode<Value>(format, replaced(text, label, other));
        BOOST_TEST(!relabelled.has_value() && relabelled.error() == codecs::error::invalid_prefix);
    }
}

/**
 * Checks that `format`, `formats::pem(inner)` of the pair, writes `text` through codecs' default
 * result, the span form and the member when the type has it, and reads it back to a value that
 * writes `text` again.
 */
template <class Value, class Inner>
void check_pem_writes(formats::pem_t<Inner> const& format, Value const& value,
                      std::string_view text) {
    auto const written = codecs::encode(format, value);
    if (BOOST_TEST(written.has_value())) {
        BOOST_TEST(written->view() == text);
    }
    if constexpr (requires { value.encode(format); }) {
        auto const by_member = value.encode(format);
        BOOST_TEST(by_member.has_value() && by_member->view() == text);
    }
    std::array<char, formats::max_encoded_size<formats::pem_t<Inner>, Value>> out{};
    auto const into_span = codecs::encode(format, value, std::span<char>(out));
    if (BOOST_TEST(into_span.has_value())) {
        BOOST_TEST(std::string_view(out.data(), *into_span) == text);
    }
    auto const decoded = codecs::decode<Value>(format, text);
    if (BOOST_TEST(decoded.has_value())) {
        auto const again = codecs::encode(format, *decoded);
        BOOST_TEST(again.has_value() && again->view() == text);
    }
}

/**
 * Checks that the PEM of `value` in `format`, `formats::pem(inner)` of a crypto pair, is written
 * with `label`, the inner format's, and read with it alone (owner decision 1, "the label can never
 * be wrong"): the label is in the format's type, codecs' `basic_armor` of
 * `detail::pem_label<Inner>`, whose value is `label`; `text`, the PEM `format` writes, is framed
 * by its BEGIN and END lines in every form (check_pem_writes); `text` relabelled `CERTIFICATE` or
 * `EC PRIVATE KEY` is codecs' invalid_prefix. A hand-built armor with another label stops the
 * build (the message tests pem_other_armor and pem_other_basic_armor).
 */
template <class Value, class Inner>
void check_pem_label_fixed(formats::pem_t<Inner> const& format, Value const& value,
                           std::string_view text, std::string_view label) {
    static_assert(std::is_same_v<std::remove_cvref_t<decltype(format.outer)>,
                                 codecs::formats::basic_armor<crypto::detail::pem_label<Inner>>>);
    BOOST_TEST(crypto::detail::pem_label<Inner>::value == label);
    std::string const begin = "-----BEGIN " + std::string(label) + "-----\n";
    std::string const end = "-----END " + std::string(label) + "-----\n";
    BOOST_TEST(text.starts_with(begin) && text.ends_with(end));
    check_pem_writes(format, value, text);
    check_other_labels_refused<Value>(format, text, label);
}

/**
 * The labels of a curve's PEM: each kind's text read as the other's is codecs' invalid_prefix,
 * and each is read and written with its own label alone, the one in its format's type
 * (check_pem_label_fixed).
 */
template <class Keypair, class PublicKey>
void check_pem_labels(Keypair const& pair, PublicKey const& key) {
    auto const private_text = crypto::encode(formats::pem(formats::pkcs8), pair);
    auto const public_text = crypto::encode(formats::pem(formats::spki), key);
    if (!BOOST_TEST(private_text.has_value()) || !BOOST_TEST(public_text.has_value())) {
        return;
    }
    auto const pair_of_public =
        crypto::decode<Keypair>(formats::pem(formats::pkcs8), public_text->view());
    BOOST_TEST(!pair_of_public.has_value() &&
               pair_of_public.error() == codecs::error::invalid_prefix);
    auto const key_of_private =
        crypto::decode<PublicKey>(formats::pem(formats::spki), private_text->view());
    BOOST_TEST(!key_of_private.has_value() &&
               key_of_private.error() == codecs::error::invalid_prefix);
    check_pem_label_fixed(formats::pem(formats::pkcs8), pair, private_text->view(), "PRIVATE KEY");
    check_pem_label_fixed(formats::pem(formats::spki), key, public_text->view(), "PUBLIC KEY");
}

/**
 * A moved-from key pair and a span too short as well: the value codecs give the value's fault
 * first, as codecs orders an encode's; codecs' buffer form, which checks the exact size before it
 * calls them, refuses the size first. Nothing is written either way.
 */
template <class Keypair>
void check_moved_from_short_spans(Keypair const& source) {
    constexpr std::size_t pkcs8_size = formats::max_encoded_size<formats::pkcs8_t, Keypair>;
    constexpr std::size_t raw_size = formats::max_encoded_size<formats::raw_t<>, Keypair>;
    std::array<std::uint8_t, pkcs8_size> pkcs8_out{};
    pkcs8_out.fill(untouched_byte);
    std::array<std::uint8_t, raw_size> raw_out{};
    raw_out.fill(untouched_byte);
    using raw_codec = codecs::value_codec<formats::raw_t<>, Keypair>;
    using pkcs8_codec = codecs::value_codec<formats::pkcs8_t, Keypair>;
    auto const short_raw =
        raw_codec::encode(formats::raw, source, std::span(raw_out).first(raw_size - 1));
    BOOST_TEST(!short_raw.has_value() && short_raw.error() == crypto::error::invalid_state);
    auto const short_pkcs8 =
        pkcs8_codec::encode(formats::pkcs8, source, std::span(pkcs8_out).first(pkcs8_size - 1));
    BOOST_TEST(!short_pkcs8.has_value() && short_pkcs8.error() == crypto::error::invalid_state);
    auto const short_span =
        crypto::encode(formats::pkcs8, source, std::span(pkcs8_out).first(pkcs8_size - 1));
    BOOST_TEST(!short_span.has_value() && short_span.error() == codecs::error::output_too_small);
    BOOST_TEST(all_untouched(raw_out));
    BOOST_TEST(all_untouched(pkcs8_out));
}

/**
 * A moved-from key pair given to every private format (Review Focus 3): `whole`, a key pair,
 * given to `crypto::encode` with `std::move` is still whole (encode takes it by reference); then
 * moved from, it is invalid_state in raw, pkcs8 and pem(pkcs8), through the verbs, the member and
 * the span forms, nothing written to a span, no partial secret in a result.
 */
template <class Keypair>
void check_moved_from_key_pair(Keypair& whole) {
    // NOLINTNEXTLINE(performance-move-const-arg,hicpp-move-const-arg): the call this pins
    auto const not_moved = crypto::encode(formats::pkcs8, std::move(whole));
    BOOST_TEST(not_moved.has_value());
    // NOLINTNEXTLINE(bugprone-use-after-move,hicpp-invalid-access-moved): encode moved nothing
    BOOST_TEST(whole.public_key().has_value());

    auto const taken = std::move(whole);
    static_cast<void>(taken);
    // NOLINTBEGIN(bugprone-use-after-move,hicpp-invalid-access-moved): the moved-from key pair
    // is what this case gives each private format
    Keypair const& source = whole;
    auto const pkcs8 = crypto::encode(formats::pkcs8, source);
    BOOST_TEST(!pkcs8.has_value() && pkcs8.error() == crypto::error::invalid_state);
    auto const raw = crypto::encode(formats::raw, source);
    BOOST_TEST(!raw.has_value() && raw.error() == crypto::error::invalid_state);
    auto const text = crypto::encode(formats::pem(formats::pkcs8), source);
    BOOST_TEST(!text.has_value() && text.error() == crypto::error::invalid_state);
    auto const member = source.encode(formats::pkcs8);
    BOOST_TEST(!member.has_value() && member.error() == crypto::error::invalid_state);

    std::array<std::uint8_t, formats::max_encoded_size<formats::pkcs8_t, Keypair>> pkcs8_out{};
    pkcs8_out.fill(untouched_byte);
    auto const pkcs8_written = crypto::encode(formats::pkcs8, source, std::span(pkcs8_out));
    BOOST_TEST(!pkcs8_written.has_value() && pkcs8_written.error() == crypto::error::invalid_state);
    BOOST_TEST(all_untouched(pkcs8_out));
    std::array<std::uint8_t, formats::max_encoded_size<formats::raw_t<>, Keypair>> raw_out{};
    raw_out.fill(untouched_byte);
    auto const raw_written = crypto::encode(formats::raw, source, std::span(raw_out));
    BOOST_TEST(!raw_written.has_value() && raw_written.error() == crypto::error::invalid_state);
    BOOST_TEST(all_untouched(raw_out));
    std::array<char, formats::max_encoded_size<formats::pem_t<formats::pkcs8_t>, Keypair>>
        text_out{};
    text_out.fill(untouched_char);
    auto const text_written =
        crypto::encode(formats::pem(formats::pkcs8), source, std::span(text_out));
    BOOST_TEST(!text_written.has_value() && text_written.error() == crypto::error::invalid_state);
    BOOST_TEST(all_untouched(text_out));

    check_moved_from_short_spans(source);
    // NOLINTEND(bugprone-use-after-move,hicpp-invalid-access-moved)
}

}  // namespace webcpp::crypto::test

#endif  // WEBCPP_TEST_CRYPTO_SUPPORT_FORMAT_CHECKS_HPP
