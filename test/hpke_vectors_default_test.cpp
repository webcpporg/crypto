// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// HPKE (RFC 9180) against the CFRG test vectors on the default backends of every family it uses
// (support/hpke_vectors.hpp): X25519 and ChaCha20-Poly1305 on libsodium, P-256 on BearSSL, and
// AES-GCM on its default, natively OpenSSL and on WebAssembly BearSSL. All 64 entries of the
// suites crypto has, every mode, every encryption in order and every export.

#include <webcpp/crypto/public_key_encryption/hpke.hpp>
#include <webcpp/test/exit_status.hpp>

#include "support/hpke_vectors.hpp"

#include <boost/core/lightweight_test.hpp>

namespace {

namespace hpke = webcpp::crypto::public_key_encryption::hpke;

/** A suite on the default backends. */
template <class KeyEncapsulation, class KeyDerivation, class Cipher>
using default_suite = hpke::suite<KeyEncapsulation, KeyDerivation, Cipher>;

}  // namespace

int main() {
    namespace vectors = webcpp::test::hpke_vectors;
    vectors::check_counts(vectors::check_file<default_suite>());
    return webcpp::test::exit_status(boost::report_errors());
}
