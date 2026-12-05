// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// RFC 8439 section 2.8's AEAD composed from the raw pieces on Emscripten, which has no OpenSSL
// (design D17): the raw ChaCha20 on libsodium and BearSSL, Poly1305 on libsodium, ChaCha20-Poly1305
// on libsodium and BearSSL, the 4 combinations of composition_rfc8439_test.cpp's 18 without
// OpenSSL, each the same cases (support/composition_checks.hpp).

#include <webcpp/crypto/backends/bearssl.hpp>
#include <webcpp/crypto/backends/sodium.hpp>
#include <webcpp/test/exit_status.hpp>

#include "support/composition_checks.hpp"

#include <boost/core/lightweight_test.hpp>

#include <tuple>

namespace {

using webcpp::crypto::backends::bearssl;
using webcpp::crypto::backends::sodium;

}  // namespace

int main() {
    webcpp::test::run_composition_matrix<
        std::tuple<sodium, sodium, sodium>, std::tuple<sodium, sodium, bearssl>,
        std::tuple<bearssl, sodium, sodium>, std::tuple<bearssl, sodium, bearssl>>();
    return webcpp::test::exit_status(boost::report_errors());
}
