// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

/**
 Whether a backend has an algorithm, or one capability of it, on the target being compiled, and
 whether secret key bytes may leave it or enter it, as the capability table,
 `doc/tables/crypto.json`, says. None of it needs a backend's header or library.

 @see "The backends", in the guide.
*/
#ifndef WEBCPP_CRYPTO_SUPPORTS_HPP
#define WEBCPP_CRYPTO_SUPPORTS_HPP

#include <webcpp/crypto/config.hpp>

#include <webcpp/crypto/detail/capabilities.hpp>

namespace webcpp::crypto {

/**
 * `true` exactly where the capability table says that `Backend` has `Algorithm` on the target
 * being compiled: the algorithm's use operations (signing and verifying for a signature
 * algorithm, agreement for an agreement, sealing and opening for an AEAD or a box, the
 * operation of the rest), whatever the backend has of importing, generating and exporting its
 * keys, which `supports_capability_v` answers.
 *
 * A cell decided at run time is `true` too: its factory then reports `not_supported` on a
 * machine that lacks it. It needs no backend's header and no library: a program asks it of a
 * backend it does not link.
 *
 * @tparam Algorithm An algorithm's type, which names its `family_type` and its `name_type`, as
 * `ciphers::aes256_gcm` does.
 * @tparam Backend A backend tag of `backends`.
 */
template <class Algorithm, class Backend>
inline constexpr bool supports_v =
    detail::supported<typename Algorithm::family_type, typename Algorithm::name_type, Backend>;

/**
 * `true` exactly where the capability table says that `Backend` has the capability `Capability`
 * on the target being compiled.
 *
 * One cell per capability, finer than `supports_v`, so that a program asks before it calls what
 * a backend may lack, as `supports_capability_v<capabilities::p256_export, Backend>` before
 * `secret()`. P-256's ECDSA comes in a digest form (`p256_ecdsa_signing`,
 * `p256_ecdsa_verifying`), which signs a prehashed digest, and a message form
 * (`p256_ecdsa_message_signing`, `p256_ecdsa_message_verifying`), which hashes inside;
 * `supports_v` counts either. Like `supports_v`, it needs no backend's header and no library.
 *
 * @tparam Capability A capability tag of `capabilities`.
 * @tparam Backend A backend tag of `backends`.
 */
template <class Capability, class Backend>
inline constexpr bool supports_capability_v = detail::capability_supported<Capability, Backend>;

/**
 * Whether the bytes of a secret key that `Backend` holds may leave it.
 *
 * They leave it through `secret()`, the private formats (`pkcs8`, `pem(pkcs8)`, a key pair's
 * `raw`) and Ed25519's conversion to an X25519 key pair. True for every backend crypto ships; false
 * for a backend whose keys never leave it, which then has no export capability. It needs no
 * backend's header and no library.
 *
 * @tparam Backend A backend tag of `backends`.
 */
template <class Backend>
inline constexpr bool exports_secret_keys_v = detail::exports_secret_keys_v<Backend>;

/**
 * Whether the bytes of a secret key may enter `Backend`.
 *
 * They enter it through a key pair's `from_secret`, `async_from_secret` and private decodes; a
 * cipher's `from_key` does not consult it. True for every backend crypto ships; false for a backend
 * that only generates its keys, which then has no import capability. It needs no backend's header
 * and no library.
 *
 * @tparam Backend A backend tag of `backends`.
 */
template <class Backend>
inline constexpr bool imports_secret_keys_v = detail::imports_secret_keys_v<Backend>;

}  // namespace webcpp::crypto

#endif  // WEBCPP_CRYPTO_SUPPORTS_HPP
