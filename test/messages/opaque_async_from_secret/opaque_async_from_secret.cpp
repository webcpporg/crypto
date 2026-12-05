// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// On the test-only opaque backend's form that completes by itself (test/backends/opaque.hpp), whose
// keys never leave it and whose engine has no async_import_secret, a P-256 key pair's
// async_from_secret stops with the refusal of the import trait, which names imports_secret_keys_v
// and async_generate, and with that error alone (backend-concepts design D6's amendment, D9).

// clang's -verify reads a directive from one comment line: wrapped, it checks nothing, so each
// whole text stays on one line.
// clang-format off
// expected-error@webcpp/crypto/async.hpp:* {{webcpp::crypto: this backend keeps its keys: no secret key enters it (crypto::imports_secret_keys_v is false), so async_from_secret is not available on it; make a key with async_generate.}}
// clang-format on
#include "../../backends/opaque.hpp"

#include <webcpp/asio/io_context.hpp>
#include <webcpp/crypto/async.hpp>
#include <webcpp/crypto/curves/p256.hpp>

#include <boost/system/error_code.hpp>

#include <array>
#include <cstdint>

namespace {

using p256_keypair =
    webcpp::crypto::curves::p256::basic_keypair<webcpp::test::opaque_backend::opaque_async>;

/** Makes a P-256 key pair from a scalar, asynchronously, on that form. */
void imported(webcpp::asio::io_context& context) {
    static constexpr std::array<std::uint8_t, 32> scalar{1};
    p256_keypair::async_from_secret(context.get_executor(), scalar,
                                    [](boost::system::error_code, p256_keypair) {});
}

}  // namespace

// The function is compiled, which is the test; it is never run.
int main() {
    static_cast<void>(&imported);
    return 0;
}
