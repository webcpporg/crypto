// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// RFC 9001 Appendix A.1 to A.4 (QUIC version 1 packet protection) on OpenSSL: AES-128-GCM and
// the header protection's AES-128 block both on backends::openssl (support/quic_rfc9001.hpp).

#include <webcpp/crypto/backends/openssl.hpp>
#include <webcpp/crypto/ciphers/aes.hpp>
#include <webcpp/crypto/ciphers/gcm.hpp>
#include <webcpp/test/exit_status.hpp>

#include "support/quic_rfc9001.hpp"

#include <boost/core/lightweight_test.hpp>

int main() {
    namespace ciphers = webcpp::crypto::ciphers;
    using webcpp::crypto::backends::openssl;
    webcpp::test::quic_rfc9001::check_appendix_a<ciphers::gcm<ciphers::aes128<openssl>>,
                                                 ciphers::aes128<openssl>>();
    return webcpp::test::exit_status(boost::report_errors());
}
