// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// A cipher of crypto::ciphers named as an HPKE suite's cipher: the suite's parameter is an
// hpke::cipher tag, which wraps it, so the build stops at the concept suite_cipher (design D2), and
// with that error alone.

#include <webcpp/crypto/backends/sodium.hpp>
#include <webcpp/crypto/ciphers/aes256_gcm.hpp>
#include <webcpp/crypto/public_key_encryption/hpke.hpp>

namespace hpke = webcpp::crypto::public_key_encryption::hpke;

/** The suite, its cipher a cipher of crypto::ciphers. */
using wrong_suite =
    // expected-error@+1 {{constraints not satisfied for class template 'suite'}}
    hpke::suite<hpke::key_encapsulation::x25519_hkdf_sha256, hpke::key_derivation::hkdf_sha256,
                webcpp::crypto::ciphers::aes128_gcm>;

int main() {
    return 0;
}
