// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// ChaCha20, RFC 8439's raw stream cipher, on BearSSL, on every target: RFC 8439's known answers,
// every guard, the counter's end, the stream across calls, the nonce inside the data, empty data,
// the key as a secret and moves (support/stream_cipher_checks.hpp). BearSSL runs SSE2's code where
// the CPU has it; chacha20_bearssl_portable_test.cpp runs the portable code. Each program first
// checks that BearSSL runs the code the seam says.

#include <webcpp/crypto/backends/bearssl.hpp>
#include <webcpp/crypto/ciphers/chacha20.hpp>
#include <webcpp/crypto/supports.hpp>
#include <webcpp/test/exit_status.hpp>

#include "support/stream_cipher_checks.hpp"

#include <boost/core/lightweight_test.hpp>

#include <cstdio>

namespace crypto = webcpp::crypto;

using chacha20 = crypto::ciphers::chacha20<crypto::backends::bearssl>;

static_assert(crypto::supports_v<chacha20, crypto::backends::bearssl>);

namespace {

/** Checks that BearSSL runs the code the seam selects. */
void check_code_paths() {
#ifdef WEBCPP_CRYPTO_DETAIL_BEARSSL_PORTABLE
    // On every target the seam keeps the constant-time portable code.
    BOOST_TEST(crypto::detail::bearssl_chacha20() == &br_chacha20_ct_run);
#else
    // Without it, SSE2's ChaCha20 where the CPU and the build have it.
    br_chacha20_run const sse2 = br_chacha20_sse2_get();
    BOOST_TEST(crypto::detail::bearssl_chacha20() ==
               (sse2 != nullptr ? sse2 : &br_chacha20_ct_run));
    std::printf("BearSSL's ChaCha20: %s\n", sse2 != nullptr ? "SSE2" : "ct");
#endif
}

}  // namespace

int main() {
    check_code_paths();
    webcpp::test::check_stream_cipher<chacha20>();
    return webcpp::test::exit_status(boost::report_errors());
}
