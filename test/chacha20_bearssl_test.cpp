// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// ChaCha20, RFC 8439's raw stream cipher, on BearSSL, on every target: RFC 8439's known answers,
// every guard, the counter's end, the stream across calls, the nonce inside the data, empty data,
// the key as a secret and moves (support/stream_cipher_checks.hpp). BearSSL runs SSE2's code where
// the CPU has it; chacha20_bearssl_portable_test.cpp runs the portable code.

#include <webcpp/crypto/backends/bearssl.hpp>
#include <webcpp/crypto/ciphers/chacha20.hpp>
#include <webcpp/crypto/supports.hpp>
#include <webcpp/test/exit_status.hpp>

#include "support/stream_cipher_checks.hpp"

#include <boost/core/lightweight_test.hpp>

namespace crypto = webcpp::crypto;

using chacha20 = crypto::ciphers::chacha20<crypto::backends::bearssl>;

static_assert(crypto::supports_v<chacha20, crypto::backends::bearssl>);

int main() {
    webcpp::test::check_stream_cipher<chacha20>();
    return webcpp::test::exit_status(boost::report_errors());
}
