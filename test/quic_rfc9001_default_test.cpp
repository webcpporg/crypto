// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// RFC 9001 Appendix A.1 to A.4 (QUIC version 1 packet protection) on the defaults a program
// writes, aes128_gcm and aes128<>: natively OpenSSL for both, on wasip2, wasip3 and Emscripten
// BearSSL and ctaes (support/quic_rfc9001.hpp).

#include <webcpp/crypto/ciphers/aes256_gcm.hpp>
#include <webcpp/crypto/ciphers/aes_block.hpp>
#include <webcpp/test/exit_status.hpp>

#include "support/quic_rfc9001.hpp"

#include <boost/core/lightweight_test.hpp>

int main() {
    namespace ciphers = webcpp::crypto::ciphers;
    webcpp::test::quic_rfc9001::check_appendix_a<ciphers::aes128_gcm, ciphers::aes128<>>();
    return webcpp::test::exit_status(boost::report_errors());
}
