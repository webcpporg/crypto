// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// The toy types without their formats, encoded, do not compile on MSVC. The text is checked on
// clang, in test/messages/format_header_missing_toy.
#define WEBCPP_TEST_CRYPTO_TOY_FORMATS_UNDECLARED
#include "../../support/formats_toy.hpp"

#include <webcpp/codecs.hpp>
#include <webcpp/crypto/formats.hpp>

int main() {
    namespace codecs = webcpp::codecs;
    namespace crypto = webcpp::crypto;
    auto const encoded = codecs::encode(crypto::formats::raw, crypto::test::toy_key{});
    return encoded ? 0 : 1;
}
