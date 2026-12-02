// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// crypto::formats::spki named without <webcpp/crypto/formats.hpp> does not compile on MSVC. The
// text is checked on clang, in test/messages/format_without_header.
#include <webcpp/crypto/curves/p256.hpp>

int main() {
    namespace crypto = webcpp::crypto;
    auto const format = crypto::formats::spki;
    return format.name.empty() ? 0 : 1;
}
