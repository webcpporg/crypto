// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// The toy point decoded from its encode-only raw(xonly) does not compile on MSVC. The text is
// checked on clang, in test/messages/decode_refusal_reason_toy.
#include "../../support/formats_toy.hpp"

#include <webcpp/codecs.hpp>
#include <webcpp/crypto/formats.hpp>

#include <array>
#include <cstdint>

int main() {
    namespace codecs = webcpp::codecs;
    namespace crypto = webcpp::crypto;
    std::array<std::uint8_t, 4> const bytes{};
    auto const decoded = codecs::decode<crypto::test::toy_point>(
        crypto::formats::raw(crypto::formats::xonly), bytes);
    return decoded ? 0 : 1;
}
