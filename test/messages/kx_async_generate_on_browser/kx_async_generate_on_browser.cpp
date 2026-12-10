// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// crypto::async_generate of a kx key pair on the browser's backend, which WebCrypto lacks: the
// family's generated refusal, naming libsodium, is the build's one error, as for every key-pair
// family WebCrypto lacks, whose list generate.py derives from crypto.json (review 11 fix N3).

// clang's -verify reads a directive from one comment line: wrapped, it checks nothing, so the
// whole text stays on one line.
// clang-format off
// expected-error@webcpp/crypto/key_exchange/kx.hpp:* {{webcpp::crypto: browser has no crypto_kx. The backends that have it: sodium (native, wasip2, wasip3, emscripten).}}
// clang-format on
#include <webcpp/crypto/async.hpp>
#include <webcpp/crypto/backends/browser.hpp>
#include <webcpp/crypto/key_exchange/kx.hpp>

#include <webcpp/asio/io_context.hpp>

namespace {

namespace crypto = webcpp::crypto;
/** A kx key pair on the browser's backend. */
using keypair = crypto::key_exchange::kx_keypair<crypto::backends::browser>;

}  // namespace

int main() {
    webcpp::asio::io_context context;
    crypto::async_generate<keypair>(context.get_executor(), [](auto, auto&&) {});
    return 0;
}
