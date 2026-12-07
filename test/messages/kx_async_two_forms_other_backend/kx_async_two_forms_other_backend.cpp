// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// crypto::async_from_secret and crypto::async_generate of one kx key pair on BearSSL, a native
// backend without crypto_kx: the family's refusal, naming libsodium, is the build's one error for
// both calls; the second gave clang's "no matching function for call to refuse_through_family"
// beside it (review 11 fix 5, I1).

// clang's -verify reads a directive from one comment line: wrapped, it checks nothing, so the
// whole text stays on one line.
// clang-format off
// expected-error@webcpp/crypto/key_exchange/kx.hpp:* {{webcpp::crypto: bearssl has no crypto_kx. The backends that have it: sodium (native, wasip2, wasip3, emscripten).}}
// clang-format on
#include <webcpp/crypto/async.hpp>
#include <webcpp/crypto/backends/bearssl.hpp>
#include <webcpp/crypto/key_exchange/kx.hpp>

#include <webcpp/asio/io_context.hpp>

#include <array>
#include <cstdint>

namespace {

namespace crypto = webcpp::crypto;
/** The key pair on BearSSL. */
using keypair = crypto::key_exchange::kx_keypair<crypto::backends::bearssl>;

}  // namespace

int main() {
    webcpp::asio::io_context context;
    std::array<std::uint8_t, 32> const secret_key{1};
    crypto::async_from_secret<keypair>(context.get_executor(), secret_key, [](auto, auto&&) {});
    crypto::async_generate<keypair>(context.get_executor(), [](auto, auto&&) {});
    return 0;
}
