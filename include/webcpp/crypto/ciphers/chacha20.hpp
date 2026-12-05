// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

/**
 `chacha20`, RFC 8439's raw stream cipher of `stream_cipher.hpp`, an
 `unauthenticated_encryption::stream_cipher` (design D3) on its family's default backend unless the
 type names another: libsodium on every target, whose header it includes when the program links it
 (`default_backend_t`). A program that uses it without linking the default stops where it calls
 it, with the Jamfile line that links it. `ciphers/stream_cipher.hpp`, which it includes, brings
 its free form, `unauthenticated_encryption::apply_keystream`.

 It authenticates nothing: a program's own messages are sealed by `chacha20_poly1305`.

 On Emscripten, every function on libsodium may return `entropy_unavailable`, or
 `errc::not_supported` where there is no generator, while libsodium is not yet initialised and
 the browser's generator fails, as `backends::sodium` says.

 @see "ChaCha20, the raw stream cipher", in the guide.
*/
#ifndef WEBCPP_CRYPTO_CIPHERS_CHACHA20_HPP
#define WEBCPP_CRYPTO_CIPHERS_CHACHA20_HPP

#include <webcpp/crypto/config.hpp>

#include <webcpp/crypto/ciphers/stream_cipher.hpp>
#include <webcpp/crypto/detail/defaults.hpp>
#include <webcpp/crypto/secret_key_encryption/aead.hpp>  // detail::concept_check_backend

#if defined(WEBCPP_CRYPTO_DETAIL_DEFAULT_CHACHA20_SODIUM) && defined(WEBCPP_CRYPTO_HAS_SODIUM)
#include <webcpp/crypto/backends/sodium.hpp>
#endif

namespace webcpp::crypto::ciphers {

/**
 * RFC 8439's ChaCha20: a 32-byte key, a 12-byte nonce, a 32-bit block counter, no authentication.
 *
 * @tparam Backend The backend; the default is the family's.
 */
template <class Backend = default_backend_t<families::chacha20>>
using chacha20 = basic_chacha20<families::chacha20, Backend>;

// A raw stream cipher, which is no AEAD (design D3).
static_assert(unauthenticated_encryption::stream_cipher<chacha20<detail::concept_check_backend>>);
static_assert(!secret_key_encryption::aead::cipher<chacha20<detail::concept_check_backend>>);

}  // namespace webcpp::crypto::ciphers

#endif  // WEBCPP_CRYPTO_CIPHERS_CHACHA20_HPP
