// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// crypto::decode of a PEM pair of crypto's from bytes, not a text, stops at the in-place decode,
// which never hands a pair of crypto's to codecs' heap path (design R24), and with that error
// alone.

// clang's -verify reads a directive from one comment line: wrapped, it checks nothing, so each
// whole text stays on one line.
// clang-format off
// expected-error@webcpp/crypto/formats.hpp:* {{webcpp::crypto: a PEM decodes from a text: a std::string_view, or a contiguous range of char}}
// clang-format on

#include "../../support/formats_toy.hpp"

#include <webcpp/crypto/formats.hpp>

#include <array>
#include <cstdint>
#include <span>

int main() {
    namespace crypto = webcpp::crypto;
    std::array<std::uint8_t, 4> const bytes{};
    auto const decoded = crypto::decode<crypto::test::toy_key>(
        crypto::formats::pem(crypto::formats::spki), std::span<std::uint8_t const>(bytes));
    return decoded ? 0 : 1;
}
