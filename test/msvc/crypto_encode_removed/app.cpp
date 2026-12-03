// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// The MSVC twin of test/messages/crypto_encode_removed/crypto_encode_removed.cpp: the same program
// does not compile on MSVC, whose text is not checked; clang checks it there.
//
// crypto::encode is gone, with no alias (owner decision 29): a key is written by codecs::encode, or
// by the key's member encode. A program that still calls crypto::encode stops at the call, with
// that error alone.

#include <webcpp/crypto/curves/p256/formats.hpp>

bool written_by_the_removed_verb(webcpp::crypto::curves::p256::public_key const& key) {
    namespace crypto = webcpp::crypto;
    auto const written = crypto::encode(crypto::formats::spki, key);
    return written.has_value();
}

int main() {
    return 0;
}
