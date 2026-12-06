// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// ChaCha20-Poly1305 on the browser's backend, which WebCrypto lacks (design D12), in both forms,
// the synchronous from_key and crypto::async_from_key: the build stops with the one refusal,
// written once, that names the native backends that have it (T106), and with that error alone.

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
/** The cipher on the browser's backend. */
using cipher = crypto::ciphers::chacha20_poly1305<crypto::backends::browser>;

/** Makes the cipher from a key, synchronously. */
bool made() {
    std::array<std::uint8_t, 32> const key{};
    return cipher::from_key(key).has_value();
}

/** Makes the cipher from a key, asynchronously. */
void made_async(webcpp::asio::io_context& context) {
    std::array<std::uint8_t, 32> const key{};
    crypto::async_from_key<cipher>(context.get_executor(), key,
                                   [](boost::system::error_code, cipher) {});
}

}  // namespace

int main() {
    webcpp::asio::io_context context;
    made_async(context);
    return made() ? 0 : 1;
}
