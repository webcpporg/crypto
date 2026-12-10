// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// ChaCha20-Poly1305 on the browser's backend, which WebCrypto lacks (design D12), in its
// asynchronous form alone, crypto::async_from_key: the build stops with the one refusal that names
// the native backends that have it (T106), and with that error alone, so that the asynchronous path
// refuses on its own (review 11 M1).

// clang's -verify reads a directive from one comment line: wrapped, it checks nothing, so the
// whole text stays on one line.
// clang-format off
// expected-error@webcpp/crypto/detail/capabilities.hpp:* {{webcpp::crypto: WebCrypto has no ChaCha20-Poly1305: no form of it, synchronous or asynchronous, runs on the browser's backend, on which only AES-GCM seals and opens. The backends that have it: sodium (native, wasip2, wasip3, emscripten), bearssl (native, wasip2, wasip3, emscripten), openssl (native, wasip2, wasip3).}}
// clang-format on
#include <webcpp/crypto/async.hpp>
#include <webcpp/crypto/backends/browser.hpp>
#include <webcpp/crypto/ciphers/chacha20_poly1305.hpp>

#include <webcpp/asio/io_context.hpp>

#include <boost/system/error_code.hpp>

#include <array>
#include <cstdint>

namespace {

namespace crypto = webcpp::crypto;
/** The construction on the browser's backend. */
using cipher = crypto::ciphers::chacha20_poly1305<crypto::backends::browser>;

}  // namespace

int main() {
    webcpp::asio::io_context context;
    std::array<std::uint8_t, 32> const key{};
    crypto::async_from_key<cipher>(context.get_executor(), key,
                                   [](boost::system::error_code, cipher) {});
    return 0;
}
