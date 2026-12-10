// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// A P-256 public key's verify of crypto::signing_schemes::prehashed on the browser's backend, in
// both forms, crypto::verify and crypto::async_verify, the twin of browser_sign_p256_prehashed: the
// build stops with the one refusal that says WebCrypto has no prehash mode and names both forms and
// the backends that have it, written once and alone, never with the digest-form capability's
// assertion beside it (review 7 m1). The public key and the signature are parameters of their
// callers.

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
using public_key = crypto::curves::p256::basic_public_key<crypto::backends::browser>;

/** Verifies a signature of a digest, synchronously. */
bool verified_digest(public_key const& verifying_key,
                     crypto::curves::p256::ecdsa_signature const& signature) {
    std::array<std::uint8_t, 32> const digest{};
    return crypto::verify(crypto::signing_schemes::ecdsa_sha256,
                          crypto::verification_policies::low_s_only, signature,
                          crypto::signing_schemes::prehashed{digest}, verifying_key)
        .has_value();
}

/** Verifies a signature of a digest, asynchronously. */
void verified_digest_async(webcpp::asio::io_context& context, public_key const& verifying_key,
                           crypto::curves::p256::ecdsa_signature const& signature) {
    std::array<std::uint8_t, 32> const digest{};
    crypto::async_verify(context.get_executor(), crypto::signing_schemes::ecdsa_sha256,
                         crypto::verification_policies::low_s_only, signature,
                         crypto::signing_schemes::prehashed{digest}, verifying_key, [](auto) {});
}

}  // namespace

int main() {
    webcpp::asio::io_context context;
    std::array<std::uint8_t, 65> const point{4};
    std::array<std::uint8_t, 64> const signature_bytes{};
    auto const verifying_key = public_key::from_bytes(point);
    auto const signature = crypto::curves::p256::ecdsa_signature::from_bytes(signature_bytes);
    if (!verifying_key || !signature) {
        return 1;
    }
    verified_digest_async(context, *verifying_key, *signature);
    return verified_digest(*verifying_key, *signature) ? 0 : 1;
}
