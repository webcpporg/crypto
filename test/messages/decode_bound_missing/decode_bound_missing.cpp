// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// A value codec that decodes and states no max_decode_input_size, its decode bound, stops the
// build at detail::check_bounds, which each curve's formats header calls beside its formats_of
// (design R37), with the first of its texts, and with that error alone.

// clang's -verify reads a directive from one comment line: wrapped, it checks nothing, so each
// whole text stays on one line.
// clang-format off
// expected-error@webcpp/crypto/formats.hpp:* {{webcpp::crypto: a value codec that decodes states max_decode_input_size, its decode bound}}
// clang-format on

#include "../../support/formats_toy.hpp"

#include <webcpp/codecs.hpp>
#include <webcpp/crypto/formats.hpp>

#include <cstddef>
#include <cstdint>
#include <span>
#include <string_view>

namespace decode_bound_test {

/** A format of the test's own, whose value codec decodes and states no decode bound. */
struct unbounded_t {
    static constexpr std::string_view name = "unbounded";
};

}  // namespace decode_bound_test

template <>
struct webcpp::codecs::value_codec<decode_bound_test::unbounded_t, webcpp::crypto::test::toy_key> {
    static constexpr output_kind output = output_kind::bytes;
    static constexpr std::size_t max_encoded_size = 8;

    static result<webcpp::crypto::test::toy_key> decode(
        decode_bound_test::unbounded_t const& /*format*/,
        std::span<std::uint8_t const> /*input_bytes*/) noexcept {
        return webcpp::crypto::test::toy_key{};
    }
};

static_assert(webcpp::crypto::detail::check_bounds<decode_bound_test::unbounded_t,
                                                   webcpp::crypto::test::toy_key>());

int main() {}
