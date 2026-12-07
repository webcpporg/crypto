// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// An Ed25519ph verify, crypto::signing_schemes::eddsa_prehashed, on the browser's backend in both
// forms, a public key's verify and crypto::async_verify: the build stops with the refusal that says
// WebCrypto has no Ed25519ph, written once and alone, the twin of browser_sign_ed25519_prehashed
// that the table's Ed25519 verify row cites (review 7 I3). The public key is a parameter of its
// caller.

// clang's -verify reads a directive from one comment line: wrapped, it checks nothing, so the
// whole text stays on one line.
// clang-format off
// expected-error@webcpp/crypto/signing.hpp:* {{webcpp::crypto: WebCrypto has no Ed25519ph: crypto::signing_schemes::eddsa_prehashed's sign, verify, async_sign and async_verify, and curves::ed25519::prehashed_signer run on a backend that has it. The backends that have it: sodium (native, wasip2, wasip3, emscripten).}}
// clang-format on
#include <webcpp/crypto/async.hpp>
#include <webcpp/crypto/backends/browser.hpp>
#include <webcpp/crypto/curves/ed25519.hpp>
#include <webcpp/crypto/signing.hpp>

#include <webcpp/asio/io_context.hpp>

#include <boost/system/error_code.hpp>

#include <array>
#include <cstdint>

namespace {

namespace crypto = webcpp::crypto;
using browser = crypto::backends::browser;

/** Verifies a signature of a digest on the browser, in both forms. */
bool verified(webcpp::asio::io_context& context, crypto::curves::ed25519::public_key const& key) {
    crypto::curves::ed25519::signature const signature{};
    std::array<std::uint8_t, 64> const digest{};
    crypto::async_verify<browser>(context.get_executor(), crypto::signing_schemes::eddsa_prehashed,
                                  crypto::verification_policies::canonical, signature,
                                  crypto::signing_schemes::prehashed{digest}, key,
                                  [](boost::system::error_code) {});
    return key
        .verify<browser>(crypto::signing_schemes::eddsa_prehashed,
                         crypto::verification_policies::canonical, signature,
                         crypto::signing_schemes::prehashed{digest})
        .has_value();
}

}  // namespace

int main() {
    webcpp::asio::io_context context;
    std::array<std::uint8_t, 32> const key_bytes{};
    auto const key = crypto::curves::ed25519::public_key::from_bytes(key_bytes);
    return key && verified(context, *key) ? 0 : 1;
}
