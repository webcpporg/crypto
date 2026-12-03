// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// A forms_of without the default form does not compile on MSVC. The text is checked on clang, in
// test/messages/forms_without_default.
#include "../../support/formats_toy.hpp"

#include <webcpp/codecs.hpp>
#include <webcpp/crypto/formats.hpp>

/** The toy key's spki with the compressed form alone, the default left out. */
template <>
struct webcpp::crypto::detail::forms_of<webcpp::crypto::formats::spki_t<>,
                                        webcpp::crypto::test::toy_key> {
    using type = form_list<formats::compressed_t>;
};

int main() {
    namespace codecs = webcpp::codecs;
    namespace crypto = webcpp::crypto;
    auto const encoded = codecs::encode(crypto::formats::spki, crypto::test::toy_key{});
    return encoded ? 0 : 1;
}
