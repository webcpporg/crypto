// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// A forms_of specialization that leaves out formats::default_form_t, here the toy key's spki
// given the compressed form alone, stops codecs::encode of the plain format, which names the
// default form, and with that error alone.

// clang's -verify reads a directive from one comment line: wrapped, it checks nothing, so each
// whole text stays on one line.
// clang-format off
// expected-error@webcpp/crypto/formats.hpp:* {{webcpp::crypto: a forms_of specialization lists formats::default_form_t, the form of a format named without one}}
// clang-format on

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
