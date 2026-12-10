// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// crypto::async_from_secret of a secp256k1 key pair on the browser's backend, with a typed handler
// that names the key pair: the family's generated refusal, which names libsecp256k1, is the build's
// one error, before any member (T108; review 11 I1).

// clang's -verify reads a directive from one comment line: wrapped, it checks nothing, so the
// whole text stays on one line.
// clang-format off
// expected-error@webcpp/crypto/curves/secp256k1.hpp:* {{webcpp::crypto: browser has no secp256k1. The backends that have it: secp256k1 (native, wasip2, wasip3, emscripten).}}
// clang-format on
#include <webcpp/crypto/async.hpp>
#include <webcpp/crypto/backends/browser.hpp>
#include <webcpp/crypto/curves/secp256k1.hpp>
#include <webcpp/crypto/signing.hpp>

#include <webcpp/asio/io_context.hpp>

#include <boost/system/error_code.hpp>

#include <array>
#include <cstdint>

namespace {

namespace crypto = webcpp::crypto;
/** A secp256k1 key pair on the browser's backend, which WebCrypto lacks. */
using keypair = crypto::curves::secp256k1::basic_keypair<crypto::backends::browser>;

}  // namespace

int main() {
    webcpp::asio::io_context context;
    std::array<std::uint8_t, 32> const secret_key{1};
    crypto::async_from_secret<keypair>(context.get_executor(), secret_key,
                                       [](boost::system::error_code, keypair) {});
    return 0;
}
