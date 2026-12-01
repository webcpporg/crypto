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
// (check_secret_result). A program that includes this header is built with
// WEBCPP_SECURE_TEST_WIPE_RECORD, and includes it once: it defines the allocation counter
// (support/counting.hpp) and the wipe record (support/wipe_record.hpp).

#ifndef WEBCPP_TEST_CRYPTO_SUPPORT_FORMAT_CHECKS_HPP
#define WEBCPP_TEST_CRYPTO_SUPPORT_FORMAT_CHECKS_HPP

#include "counting.hpp"
#include "wipe_record.hpp"

#include <webcpp/codecs.hpp>
#include <webcpp/crypto/formats.hpp>

#include <boost/core/lightweight_test.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <type_traits>
#include <utility>
#include <vector>

namespace webcpp::crypto::test {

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

}  // namespace webcpp::crypto::test

#endif  // WEBCPP_TEST_CRYPTO_SUPPORT_FORMAT_CHECKS_HPP
