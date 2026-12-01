// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// formats::pem of der does not compile on MSVC. The text is checked on clang, in
// test/messages/pem_of_der.
#include <webcpp/crypto/formats.hpp>

int main() {
    namespace formats = webcpp::crypto::formats;
    auto const format = formats::pem(formats::der);
    return format.outer.label().empty() ? 0 : 1;
}
