// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

/**
 Every header of webcpp::crypto that needs no backend, `formats.hpp` among them (the format tags
 and `formats::pem`, codecs' armor over a key's DER), the header of each backend the build links
 with what it alone holds (libsecp256k1's secp256k1; libsodium's Ed25519 and X25519 with their key
 formats, `crypto_kx`, boxes and sealed boxes), `ciphers/aes256_gcm.hpp`, whose `aes128_gcm` and
 `aes256_gcm` name AES-GCM's default backend, `ciphers/aes_block.hpp`, whose `aes256<>` names the
 block cipher's, `ciphers/chacha20_poly1305.hpp`, `ciphers/chacha20.hpp`,
 `authenticators/poly1305.hpp` and `secret_key_encryption/secretbox.hpp`, whose AEADs, raw
 ChaCha20, Poly1305 and secret boxes name libsodium,
 `curves/p256.hpp` with its key formats, whose key pairs name BearSSL, and
 `public_key_encryption/hpke.hpp`, RFC 9180's HPKE, whose suites take each family's default: a
 program that does not link the default names another in the type, as
 `ciphers::gcm<ciphers::aes256<backends::openssl>>` on WebAssembly or
 `ciphers::chacha20_poly1305<backends::bearssl>`, or, for the original ChaCha20-Poly1305,
 XChaCha20-Poly1305 and the secret boxes, which libsodium alone has, links libsodium.

 It leaves out `<webcpp/crypto/async.hpp>`, the asynchronous family, and
 `<webcpp/crypto/backends/browser.hpp>`, the browser's WebCrypto on Emscripten, both of which bring
 webcpp::asio (`<library>/webcpp/asio//asio`, which `/webcpp/crypto//browser` names): a program
 includes them by itself.
*/
#ifndef WEBCPP_CRYPTO_HPP
#define WEBCPP_CRYPTO_HPP

#include <webcpp/crypto/config.hpp>

#include <webcpp/crypto/authenticators/poly1305.hpp>
#include <webcpp/crypto/ciphers/aead.hpp>
#include <webcpp/crypto/ciphers/aes.hpp>
#include <webcpp/crypto/ciphers/aes256_gcm.hpp>
#include <webcpp/crypto/ciphers/aes_block.hpp>
#include <webcpp/crypto/ciphers/chacha20.hpp>
#include <webcpp/crypto/ciphers/chacha20_poly1305.hpp>
#include <webcpp/crypto/ciphers/gcm.hpp>
#include <webcpp/crypto/curves/p256.hpp>
#include <webcpp/crypto/curves/p256/formats.hpp>
#include <webcpp/crypto/error.hpp>
#include <webcpp/crypto/factories.hpp>
#include <webcpp/crypto/formats.hpp>
#include <webcpp/crypto/keypair.hpp>
#include <webcpp/crypto/public_key_encryption/hpke.hpp>
#include <webcpp/crypto/random_device.hpp>  // lint-world: the system's entropy, a purpose of crypto
#include <webcpp/crypto/secret_key_encryption/aead.hpp>
#include <webcpp/crypto/secret_key_encryption/authenticated_box.hpp>
#include <webcpp/crypto/secret_key_encryption/secretbox.hpp>
#include <webcpp/crypto/signing.hpp>
#include <webcpp/crypto/single_use_key_authentication/authenticator.hpp>
#include <webcpp/crypto/supports.hpp>
#include <webcpp/crypto/unauthenticated_encryption/stream_cipher.hpp>
#include <webcpp/secure/constant_time_equal.hpp>
#include <webcpp/secure/erase_secret.hpp>
#include <webcpp/secure/secret.hpp>

#ifdef WEBCPP_CRYPTO_HAS_BEARSSL
#include <webcpp/crypto/backends/bearssl.hpp>
#endif
#ifdef WEBCPP_CRYPTO_HAS_OPENSSL
#include <webcpp/crypto/backends/openssl.hpp>
#endif

#ifdef WEBCPP_CRYPTO_HAS_CTAES
#include <webcpp/crypto/backends/ctaes.hpp>
#endif

#ifdef WEBCPP_CRYPTO_HAS_SODIUM
#include <webcpp/crypto/backends/sodium.hpp>
#include <webcpp/crypto/curves/ed25519.hpp>
#include <webcpp/crypto/curves/ed25519/formats.hpp>
#include <webcpp/crypto/curves/x25519.hpp>
#include <webcpp/crypto/curves/x25519/formats.hpp>
#include <webcpp/crypto/key_exchange/kx.hpp>
#include <webcpp/crypto/public_key_encryption/box.hpp>
#include <webcpp/crypto/public_key_encryption/sealed_box.hpp>
#endif

#ifdef WEBCPP_CRYPTO_HAS_SECP256K1
#include <webcpp/crypto/curves/secp256k1.hpp>
#include <webcpp/crypto/curves/secp256k1/ellswift.hpp>
#include <webcpp/crypto/curves/secp256k1/formats.hpp>
#include <webcpp/crypto/curves/secp256k1/musig.hpp>
#include <webcpp/crypto/curves/secp256k1/silent_payments.hpp>
#include <webcpp/crypto/curves/secp256k1/tweak.hpp>
#endif

#endif  // WEBCPP_CRYPTO_HPP
