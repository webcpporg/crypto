// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// RFC 8439 section 2.8's AEAD composed from the raw pieces as an 18-cell cross-backend matrix
// (design D17, owner decision 6), on native, wasip2 and wasip3: the raw ChaCha20 on libsodium,
// BearSSL and OpenSSL, times Poly1305 on libsodium and OpenSSL, times ChaCha20-Poly1305 on
// libsodium, BearSSL and OpenSSL, each the same cases (support/composition_checks.hpp). One
// program links every backend, as the agreement tests do: crypto's one-backend-per-file rule does
// not apply to a cross-backend test. composition_rfc8439_emscripten_test.cpp runs the 4
// combinations without OpenSSL on Emscripten.

#include <webcpp/crypto/backends/bearssl.hpp>
#include <webcpp/crypto/backends/openssl.hpp>
#include <webcpp/crypto/backends/sodium.hpp>
#include <webcpp/test/exit_status.hpp>

#include "support/composition_checks.hpp"

#include <boost/core/lightweight_test.hpp>

#include <tuple>

namespace {

using webcpp::crypto::backends::bearssl;
using webcpp::crypto::backends::openssl;
using webcpp::crypto::backends::sodium;

}  // namespace

int main() {
    webcpp::test::run_composition_matrix<
        std::tuple<sodium, sodium, sodium>, std::tuple<sodium, sodium, bearssl>,
        std::tuple<sodium, sodium, openssl>, std::tuple<sodium, openssl, sodium>,
        std::tuple<sodium, openssl, bearssl>, std::tuple<sodium, openssl, openssl>,
        std::tuple<bearssl, sodium, sodium>, std::tuple<bearssl, sodium, bearssl>,
        std::tuple<bearssl, sodium, openssl>, std::tuple<bearssl, openssl, sodium>,
        std::tuple<bearssl, openssl, bearssl>, std::tuple<bearssl, openssl, openssl>,
        std::tuple<openssl, sodium, sodium>, std::tuple<openssl, sodium, bearssl>,
        std::tuple<openssl, sodium, openssl>, std::tuple<openssl, openssl, sodium>,
        std::tuple<openssl, openssl, bearssl>, std::tuple<openssl, openssl, openssl>>();
    return webcpp::test::exit_status(boost::report_errors());
}
