// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// On the test-only opaque backend's form that completes by itself (test/backends/opaque.hpp),
// whose asynchronous engine verifies P-256 alone, Ed25519's async_verify stops with the assertion
// that names the engine's missing form, async_verify, and with that error alone: the engine is
// called only in the branch the form opens, and the other completes with the operation's own
// result (backend-concepts design D9, review 3.2's M4). The key and the signature are parameters
// of their caller.

// clang's -verify reads a directive from one comment line: wrapped, it checks nothing, so each
// whole text stays on one line.
// clang-format off
// expected-error@webcpp/crypto/async.hpp:* {{webcpp::crypto: this backend completes by itself, and its engine has no async_verify: async_verify is not available on it.}}
// clang-format on
#include "../../backends/opaque.hpp"

#include <webcpp/asio/io_context.hpp>
#include <webcpp/crypto/async.hpp>
#include <webcpp/crypto/curves/ed25519.hpp>
#include <webcpp/crypto/signing.hpp>

#include <boost/system/error_code.hpp>

#include <array>
#include <cstdint>
#include <span>

namespace {

namespace crypto = webcpp::crypto;
using webcpp::test::opaque_backend::opaque_async;

/** Verifies an Ed25519 signature of a message, asynchronously, on that form. */
void verified(webcpp::asio::io_context& context,
              crypto::curves::ed25519::public_key const& public_key,
              crypto::curves::ed25519::signature const& signature) {
    static constexpr std::array<std::uint8_t, 3> message{1, 2, 3};
    crypto::async_verify<opaque_async>(context.get_executor(), crypto::signing_schemes::eddsa,
                                       crypto::verification_policies::canonical, signature,
                                       std::span<std::uint8_t const>(message), public_key,
                                       [](boost::system::error_code) {});
}

}  // namespace

// The functions are compiled, which is the test; they are never run.
int main() {
    static_cast<void>(&verified);
    return 0;
}
