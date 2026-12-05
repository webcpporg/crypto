// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// crypto::async_from_key given a type that is no AEAD, no stream cipher and no secret box, a
// crypto_box, stops with what it takes and how a crypto_box is made, and with that error alone.

// clang's -verify reads a directive from one comment line: wrapped, it checks nothing, so each
// whole text stays on one line.
// clang-format off
// expected-error@webcpp/crypto/async.hpp:* {{webcpp::crypto: async_from_key takes an AEAD (a secret_key_encryption::aead::cipher), a stream cipher (a unauthenticated_encryption::stream_cipher) or a secret box: a crypto_box is made by from_keys.}}
// clang-format on
#include <webcpp/crypto/async.hpp>
#include <webcpp/crypto/backends/sodium.hpp>
#include <webcpp/crypto/public_key_encryption/box.hpp>

#include <webcpp/asio/io_context.hpp>

#include <boost/system/error_code.hpp>

#include <array>
#include <cstdint>

int main() {
    namespace crypto = webcpp::crypto;
    using box = crypto::public_key_encryption::box;
    std::array<std::uint8_t, 32> const key{};
    webcpp::asio::io_context context;
    crypto::async_from_key<box>(context.get_executor(), key, [](boost::system::error_code, box) {});
    return 0;
}
