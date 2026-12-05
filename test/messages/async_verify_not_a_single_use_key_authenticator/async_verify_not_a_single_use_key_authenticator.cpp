// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// single_use_key_authentication::async_verify given HMAC-SHA256, webcpp::hash's MAC, whose key is
// used for many messages and which is no single-use key authenticator, stops with what it takes
// and where a reusable key's asynchronous MAC is, and with that error alone.

// clang's -verify reads a directive from one comment line: wrapped, it checks nothing, so each
// whole text stays on one line.
// clang-format off
// expected-error@webcpp/crypto/async.hpp:* {{webcpp::crypto: single_use_key_authentication::async_verify takes a single-use key authenticator (authenticators::poly1305); a reusable key's MAC is webcpp::hash::async_hmac (HMAC).}}
// clang-format on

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
