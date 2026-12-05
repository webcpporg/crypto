// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// Every public function that runs OpenSSL's code enters its own webcpp::secure::timing_guard and
// leaves the thread's DIT as it found it, on native, wasip2 and wasip3, also where DIT does not
// apply, each with valid input and with input refused before the backend
// (support/timing_coverage.hpp). A check fails, naming itself, when its call enters no guard or
// when the first guard it enters is not the one of the function it names (support/timing_seam.hpp),
// so that a function that forgot its own guard fails although it calls another guarded function.
//
// What it covers, by family; a family OpenSSL gains adds its line and its checks:
// - The AES block cipher, aes128, aes192 and aes256: from_key; basic_aes: encrypt, decrypt.
// - AES-GCM, gcm<aes128>, gcm<aes192> and gcm<aes256>: from_key, the move constructor and move
//   assignment (ruling R3), seal, open, begin_seal, update, result, and the asynchronous
//   async_from_key, async_seal and async_open, free (secret_key_encryption::aead's) and member;
//   the free crypto::from_key, secret_key_encryption::aead::seal and
//   secret_key_encryption::aead::open.
// - ChaCha20-Poly1305, aead: from_key, seal, open; the free crypto::from_key,
//   secret_key_encryption::aead::seal and secret_key_encryption::aead::open; the asynchronous
//   async_from_key, async_seal and async_open, member and free.
// - ChaCha20, chacha20: from_key, apply_keystream, the free forms and the asynchronous forms.
// - Poly1305, authenticators::poly1305: authenticate, a short key included, and verify, a matching,
//   a mismatching and a short tag included; the free single_use_key_authentication::authenticate
//   and verify; the asynchronous async_authenticate and async_verify, static and free, the same
//   calls.

#include "support/timing_seam.hpp"

#include <webcpp/crypto/authenticators/poly1305.hpp>
#include <webcpp/crypto/backends/openssl.hpp>
#include <webcpp/crypto/ciphers/aes.hpp>
#include <webcpp/crypto/ciphers/chacha20.hpp>
#include <webcpp/crypto/ciphers/chacha20_poly1305.hpp>
#include <webcpp/crypto/ciphers/gcm.hpp>
#include <webcpp/test/exit_status.hpp>

#include "support/timing_coverage.hpp"

#include <boost/core/lightweight_test.hpp>

namespace {

namespace crypto = webcpp::crypto;
using crypto::backends::openssl;

// The ciphers and the authenticator: the AES block cipher, AES-GCM, ChaCha20-Poly1305, ChaCha20
// and Poly1305.
void cover_ciphers() {
    webcpp::test::cover_aes<crypto::ciphers::aes128<openssl>>("aes128", "openssl");
    webcpp::test::cover_aes<crypto::ciphers::aes192<openssl>>("aes192", "openssl");
    webcpp::test::cover_aes<crypto::ciphers::aes256<openssl>>("aes256", "openssl");
    webcpp::test::cover_gcm<crypto::ciphers::gcm<crypto::ciphers::aes128<openssl>>>("aes128_gcm",
                                                                                    "openssl");
    webcpp::test::cover_async_gcm<crypto::ciphers::gcm<crypto::ciphers::aes128<openssl>>>(
        "aes128_gcm", "openssl");
    webcpp::test::cover_gcm<crypto::ciphers::gcm<crypto::ciphers::aes192<openssl>>>("aes192_gcm",
                                                                                    "openssl");
    webcpp::test::cover_async_gcm<crypto::ciphers::gcm<crypto::ciphers::aes192<openssl>>>(
        "aes192_gcm", "openssl");
    webcpp::test::cover_gcm<crypto::ciphers::gcm<crypto::ciphers::aes256<openssl>>>("aes256_gcm",
                                                                                    "openssl");
    webcpp::test::cover_async_gcm<crypto::ciphers::gcm<crypto::ciphers::aes256<openssl>>>(
        "aes256_gcm", "openssl");
    webcpp::test::cover_aead<crypto::ciphers::chacha20_poly1305<openssl>>("chacha20_poly1305",
                                                                          "openssl");
    webcpp::test::cover_stream_cipher<crypto::ciphers::chacha20<openssl>>("chacha20", "openssl");
    webcpp::test::cover_single_use_key_authenticator<crypto::authenticators::poly1305<openssl>>(
        "poly1305", "openssl");
}

}  // namespace

int main() {
    cover_ciphers();
    return webcpp::test::exit_status(boost::report_errors());
}
