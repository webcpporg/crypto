// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// supports_v, supports_capability_v and the secret-key traits asked with no backend's header and
// no library linked (design D7, R1, R8): a program asks them of a backend it does not link. The
// cells asked are those a program choosing a backend would ask: P-256's partial capability on
// BearSSL (its digest form, no generation, no message form), OpenSSL's AES block cipher, absent on
// Emscripten, where webcpp does not build OpenSSL, and libsodium's keys, which it imports and
// exports. A public algorithm type, AES-256-GCM's, is asked too, with its header, which includes no
// backend's when none is linked: the stand-in `algorithm` below mirrors what `supports_v` reads of
// it. generate.py checks that the guards below name every tag of `backends`.

#include <webcpp/crypto/ciphers/aes256_gcm.hpp>
#include <webcpp/crypto/supports.hpp>

#if defined(WEBCPP_CRYPTO_BACKENDS_BITCOIN_CRYPTO_HPP) ||                                         \
    defined(WEBCPP_CRYPTO_BACKENDS_BEARSSL_HPP) || defined(WEBCPP_CRYPTO_BACKENDS_OPENSSL_HPP) || \
    defined(WEBCPP_CRYPTO_BACKENDS_CTAES_HPP) || defined(WEBCPP_CRYPTO_BACKENDS_SECP256K1_HPP) || \
    defined(WEBCPP_CRYPTO_BACKENDS_SODIUM_HPP) || defined(WEBCPP_CRYPTO_BACKENDS_BROWSER_HPP)
#error "supports.hpp or aes256_gcm.hpp includes a backend's header"
#endif

namespace {

namespace crypto = webcpp::crypto;
namespace backends = webcpp::crypto::backends;
namespace capabilities = webcpp::crypto::capabilities;
namespace families = webcpp::crypto::families;
namespace tags = webcpp::crypto::tags;

/** An algorithm of `Family` named `Name`, as `supports_v` reads one. */
template <class Family, class Name>
struct algorithm {
    /** The family. */
    using family_type = Family;
    /** The algorithm. */
    using name_type = Name;
};

/** A type that is no backend of the table. */
struct no_backend {};

// P-256 on BearSSL: supported, its use operations in the digest form; no generation of its own
// and no message form, so a program that needs either asks the capability.
static_assert(crypto::supports_v<algorithm<families::p256, families::p256>, backends::bearssl>);
static_assert(!crypto::supports_v<algorithm<families::p256, families::p256>, backends::sodium>);
static_assert(crypto::supports_capability_v<capabilities::p256_import, backends::bearssl>);
static_assert(crypto::supports_capability_v<capabilities::p256_export, backends::bearssl>);
static_assert(crypto::supports_capability_v<capabilities::p256_ecdsa_signing, backends::bearssl>);
static_assert(!crypto::supports_capability_v<capabilities::p256_generate, backends::bearssl>);
static_assert(
    !crypto::supports_capability_v<capabilities::p256_ecdsa_message_signing, backends::bearssl>);
static_assert(!crypto::supports_capability_v<capabilities::p256_import, backends::sodium>);

// A program's own algorithm type: AES-256-GCM on BearSSL, on every target.
static_assert(crypto::supports_v<crypto::ciphers::aes256_gcm, backends::bearssl>);
static_assert(!crypto::supports_v<crypto::ciphers::aes256_gcm, backends::sodium>);

// OpenSSL's AES block cipher, on every target but Emscripten.
#ifdef WEBCPP_TARGET_EMSCRIPTEN
static_assert(!crypto::supports_v<algorithm<families::aes_block, tags::aes256>, backends::openssl>);
static_assert(!crypto::supports_capability_v<capabilities::aes_block, backends::openssl>);
#else
static_assert(crypto::supports_v<algorithm<families::aes_block, tags::aes256>, backends::openssl>);
static_assert(crypto::supports_capability_v<capabilities::aes_block, backends::openssl>);
#endif

// libsodium's Ed25519 keys: imported and exported, Ed25519's conversion to X25519 an export; drawn
// by the system's generator, not by the backend.
static_assert(crypto::supports_capability_v<capabilities::ed25519_export, backends::sodium>);
static_assert(crypto::supports_capability_v<capabilities::ed25519_to_x25519, backends::sodium>);
static_assert(!crypto::supports_capability_v<capabilities::ed25519_generate, backends::sodium>);
static_assert(crypto::exports_secret_keys_v<backends::sodium>);
static_assert(crypto::imports_secret_keys_v<backends::sodium>);

// A type that is no backend has nothing.
static_assert(!crypto::supports_capability_v<capabilities::p256_import, no_backend>);
static_assert(!crypto::exports_secret_keys_v<no_backend>);
static_assert(!crypto::imports_secret_keys_v<no_backend>);

}  // namespace

int main() {
    return 0;
}
