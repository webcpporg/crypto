// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// A P-256 key pair's sign of crypto::signing_schemes::prehashed on the browser's backend, in both
// forms, the synchronous member and crypto::async_sign: WebCrypto has no prehash mode (design R11),
// and the build stops with the one refusal that names both forms and the backends that have it,
// written once, with no text that names async_sign and no engine's error beside it. The key pair is
// made by from_secret, which never runs.

// clang's -verify reads a directive from one comment line: wrapped, it checks nothing, so the
// whole text stays on one line.
// clang-format off
// expected-error@webcpp/crypto/signing.hpp:* {{webcpp::crypto: WebCrypto has no prehash mode: crypto::signing_schemes::prehashed's sign, verify, async_sign and async_verify of P-256's ECDSA run on a backend that has it; on this one pass the message. The backends that have it: bearssl (native, wasip2, wasip3, emscripten).}}
// clang-format on

#include <webcpp/crypto/async.hpp>
#include <webcpp/crypto/backends/browser.hpp>
#include <webcpp/crypto/curves/p256.hpp>
#include <webcpp/crypto/signing.hpp>

#include <webcpp/asio/io_context.hpp>

#include <array>
#include <cstdint>

namespace {

namespace crypto = webcpp::crypto;
using keypair = crypto::curves::p256::basic_keypair<crypto::backends::browser>;

/** Signs a digest with the key pair, synchronously. */
bool signed_digest(keypair const& key_pair) {
    std::array<std::uint8_t, 32> const digest{};
    return key_pair
        .sign(crypto::signing_schemes::ecdsa_sha256, crypto::signing_schemes::prehashed{digest})
        .has_value();
}

/** Signs a digest with the key pair, asynchronously. */
void signed_digest_async(webcpp::asio::io_context& context, keypair const& key_pair) {
    std::array<std::uint8_t, 32> const digest{};
    crypto::async_sign(context.get_executor(), key_pair, crypto::signing_schemes::ecdsa_sha256,
                       crypto::signing_schemes::prehashed{digest}, [](auto, auto) {});
}

}  // namespace

int main() {
    webcpp::asio::io_context context;
    std::array<std::uint8_t, 32> const secret{1};
    auto made = keypair::from_secret(secret);
    signed_digest_async(context, *made);
    return made && signed_digest(*made) ? 0 : 1;
}
