// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

/**
 The curve of each value type of crypto's that has formats (design D3): `detail::curve_id` and
 `detail::curve_of_v`, which each curve's own header specializes for its types, so that a call of
 `codecs::encode` or `codecs::decode` whose curve's formats header is not included names the header
 to include. It includes no codecs header, so that a curve's own header, which never includes its
 formats header (design D2), declares its types' curve.
*/
#ifndef WEBCPP_CRYPTO_DETAIL_CURVE_OF_HPP
#define WEBCPP_CRYPTO_DETAIL_CURVE_OF_HPP

#include <webcpp/crypto/config.hpp>

namespace webcpp::crypto::detail {

/** The curves whose types have formats: the one a type's formats header belongs to. */
enum class curve_id : unsigned char {
    /** Not a type of crypto's: the verbs leave the check to codecs. */
    none,
    /** Ed25519's, `curves/ed25519/formats.hpp`. */
    ed25519,
    /** X25519's, `curves/x25519/formats.hpp`. */
    x25519,
    /** P-256's, `curves/p256/formats.hpp`. */
    p256,
    /** secp256k1's, `curves/secp256k1/formats.hpp`. */
    secp256k1,
};

/**
 * The curve of a value type of crypto's, which its curve's main header specializes, so that a call
 * whose curve's formats header is not included says which header to include.
 *
 * @tparam T The value's type.
 */
template <class T>
inline constexpr curve_id curve_of_v = curve_id::none;

}  // namespace webcpp::crypto::detail

#endif  // WEBCPP_CRYPTO_DETAIL_CURVE_OF_HPP
