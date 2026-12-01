// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// A value codec whose decode bound differs from its max_encoded_size, where no change has ruled
// that they may (detail::bounds_may_differ_v), stops the build at detail::check_bounds (design
// R37) with the second of its texts, and with that error alone.

// clang's -verify reads a directive from one comment line: wrapped, it checks nothing, so each
// whole text stays on one line.
// clang-format off
// expected-error@webcpp/crypto/formats.hpp:* {{webcpp::crypto: the decode bound equals max_encoded_size until a change rules otherwise}}
// clang-format on

#include "../../support/formats_toy.hpp"

#include <webcpp/codecs.hpp>
#include <webcpp/crypto/formats.hpp>

#include <cstddef>
#include <cstdint>
#include <span>
#include <string_view>

namespace decode_bound_test {

/** A format of the test's own, whose value codec states a decode bound past its encoding's. */
struct longer_t {
    static constexpr std::string_view name = "longer";
};

}  // namespace decode_bound_test

template <>
struct webcpp::codecs::value_codec<decode_bound_test::longer_t, webcpp::crypto::test::toy_key> {
    static constexpr output_kind output = output_kind::bytes;
    static constexpr std::size_t max_encoded_size = 8;
    static constexpr std::size_t max_decode_input_size = 9;

    static result<webcpp::crypto::test::toy_key> decode(
        decode_bound_test::longer_t const& /*format*/,
        std::span<std::uint8_t const> /*input_bytes*/) noexcept {
        return webcpp::crypto::test::toy_key{};
    }
};

static_assert(webcpp::crypto::detail::check_bounds<decode_bound_test::longer_t,
                                                   webcpp::crypto::test::toy_key>());

int main() {}
