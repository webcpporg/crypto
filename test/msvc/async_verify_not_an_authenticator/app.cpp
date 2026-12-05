// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// single_use_key_authentication::async_verify given HMAC-SHA256, webcpp::hash's MAC, which is no
// single-use key authenticator, stops where it is called: on MSVC the compile fails. The text is
// checked on clang, in test/messages/async_verify_not_a_single_use_key_authenticator.

#include <webcpp/crypto/async.hpp>
#include <webcpp/hash/config.hpp>

#include <webcpp/asio/io_context.hpp>

#include <boost/system/error_code.hpp>

#include <array>
#include <cstdint>

int main() {
    namespace hash = webcpp::hash;
    std::array<std::uint8_t, 32> const key{};
    std::array<std::uint8_t, 4> const message{};
    std::array<std::uint8_t, 32> const tag{};
    webcpp::asio::io_context context;
    webcpp::crypto::single_use_key_authentication::async_verify<
        hash::macs::hmac<hash::digests::sha2_256>>(context.get_executor(), key, message, tag,
                                                   [](boost::system::error_code) {});
    return 0;
}
