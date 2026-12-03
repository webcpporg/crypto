// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// codecs::encode of the toy key in der, a format the toy key does not have, does not compile on
// MSVC. The text is checked on clang, in test/messages/format_refused_toy.
#include "../../support/formats_toy.hpp"

#include <webcpp/codecs.hpp>
#include <webcpp/crypto/formats.hpp>

int main() {
    namespace codecs = webcpp::codecs;
    namespace crypto = webcpp::crypto;
    auto const encoded = codecs::encode(crypto::formats::der, crypto::test::toy_key{});
    return encoded ? 0 : 1;
}
