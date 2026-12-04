// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// HPKE (RFC 9180) against the CFRG test vectors with BearSSL's ciphers
// (support/hpke_vectors.hpp): the P-256 suites wholly on BearSSL, one backend for the key pairs
// and the AEAD, and the X25519 suites on hpke::backends<sodium, bearssl>, X25519 on libsodium and
// the AEAD on BearSSL, as MLS's suite 0x0001 runs natively without OpenSSL. All 64 entries of the
// suites crypto has, every mode, every encryption in order and every export.

#include <webcpp/crypto/backends/bearssl.hpp>
#include <webcpp/crypto/backends/sodium.hpp>
#include <webcpp/crypto/public_key_encryption/hpke.hpp>
#include <webcpp/test/exit_status.hpp>

#include "support/hpke_vectors.hpp"

#include <boost/core/lightweight_test.hpp>

#include <type_traits>

namespace {

namespace crypto = webcpp::crypto;
namespace hpke = crypto::public_key_encryption::hpke;

/** P-256 wholly on BearSSL; X25519 on libsodium with BearSSL's AEAD. */
template <class KeyEncapsulation>
using bearssl_backends =
    std::conditional_t<std::is_same_v<KeyEncapsulation, hpke::key_encapsulation::p256_hkdf_sha256>,
                       crypto::backends::bearssl,
                       hpke::backends<crypto::backends::sodium, crypto::backends::bearssl>>;

/** A suite whose AEAD is BearSSL's. */
template <class KeyEncapsulation, class KeyDerivation, class Cipher>
using bearssl_suite =
    hpke::suite<KeyEncapsulation, KeyDerivation, Cipher, bearssl_backends<KeyEncapsulation>>;

}  // namespace

int main() {
    namespace vectors = webcpp::test::hpke_vectors;
    vectors::check_counts(vectors::check_file<bearssl_suite>());
    return webcpp::test::exit_status(boost::report_errors());
}
