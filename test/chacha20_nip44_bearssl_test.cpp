// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// NIP-44 version 2's valid vectors end to end through ChaCha20 on BearSSL, NIP-44 composed in the
// test alone (support/nip44.hpp): the conversation keys, the message keys, the padding, every
// message both ways and the long messages.

#include "support/nip44.hpp"

#include <webcpp/crypto/backends/bearssl.hpp>
#include <webcpp/crypto/ciphers/chacha20.hpp>
#include <webcpp/test/exit_status.hpp>

#include <boost/core/lightweight_test.hpp>

int main() {
    webcpp::test::nip44::run_vectors<
        webcpp::crypto::ciphers::chacha20<webcpp::crypto::backends::bearssl>>();
    return webcpp::test::exit_status(boost::report_errors());
}
