// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// ChaCha20, RFC 8439's raw stream cipher, on libsodium, through its default type,
// ciphers::chacha20<>, whose backend is libsodium on every target: RFC 8439's known answers, every
// guard, the counter's end, the stream across calls, the nonce inside the data, empty data, the
// key as a secret and moves (support/stream_cipher_checks.hpp).

#include <webcpp/crypto/ciphers/chacha20.hpp>
#include <webcpp/crypto/supports.hpp>
#include <webcpp/test/exit_status.hpp>

#include "support/stream_cipher_checks.hpp"

#include <boost/core/lightweight_test.hpp>

#include <cstdint>
#include <type_traits>

namespace crypto = webcpp::crypto;

using chacha20 = crypto::ciphers::chacha20<>;

// The default is libsodium on every target, ChaCha20-Poly1305's, and the type names its family as
// the capability table does.
static_assert(std::is_same_v<crypto::default_backend_t<crypto::families::chacha20>,
                             crypto::backends::sodium>);
static_assert(std::is_same_v<chacha20, crypto::ciphers::basic_chacha20<crypto::families::chacha20,
                                                                       crypto::backends::sodium>>);
static_assert(std::is_same_v<chacha20::family_type, crypto::families::chacha20>);
static_assert(std::is_same_v<chacha20::name_type, crypto::families::chacha20>);
static_assert(crypto::supports_v<chacha20, crypto::backends::sodium>);
static_assert(chacha20::max_message_size == std::uint64_t{1} << 38U);

int main() {
    webcpp::test::check_stream_cipher<chacha20>();
    return webcpp::test::exit_status(boost::report_errors());
}
