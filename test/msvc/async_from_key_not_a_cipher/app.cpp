// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// crypto::async_from_key given a type that is no AEAD, no stream cipher and no secret box, a
// crypto_box, stops where it is called: on MSVC the compile fails. The text is checked on clang,
// in test/messages/async_from_key_not_a_cipher.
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
