// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// crypto::async_sign with a secp256k1 key pair on the browser's backend: the family's generated
// refusal, which names libsecp256k1, is the build's one error; async_sign adds none of its own
// (T108; review 11 I1). The key pair is a parameter.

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

/** Signs with the key pair, asynchronously. */
void signed_async(webcpp::asio::io_context& context, keypair const& key_pair) {
    std::array<std::uint8_t, 32> const message{};
    crypto::async_sign(context.get_executor(), key_pair, crypto::signing_schemes::ecdsa_sha256,
                       crypto::signing_schemes::prehashed{message}, [](auto, auto) {});
}

}  // namespace

// The function is compiled, which is the test; it is never run.
int main() {
    static_cast<void>(&signed_async);
    return 0;
}
