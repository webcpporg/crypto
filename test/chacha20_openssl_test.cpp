// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// ChaCha20, RFC 8439's raw stream cipher, on OpenSSL, on native, wasip2 and wasip3: RFC 8439's
// known answers, every guard, the counter's end, the stream across calls (OpenSSL's IV set again
// on the one context for each call), the nonce inside the data, empty data, the key as a secret
// and moves (support/stream_cipher_checks.hpp).

#include <webcpp/crypto/backends/openssl.hpp>
#include <webcpp/crypto/ciphers/chacha20.hpp>
#include <webcpp/crypto/supports.hpp>
#include <webcpp/test/exit_status.hpp>

#include "support/stream_cipher_checks.hpp"

#include <boost/core/lightweight_test.hpp>

namespace crypto = webcpp::crypto;

using chacha20 = crypto::ciphers::chacha20<crypto::backends::openssl>;

static_assert(crypto::supports_v<chacha20, crypto::backends::openssl>);

int main() {
    webcpp::test::check_stream_cipher<chacha20>();
    return webcpp::test::exit_status(boost::report_errors());
}
