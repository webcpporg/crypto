// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

/**
 What the members `encode` and `decode` of crypto's value types declare (design D1): the traits
 `detail::encode_is_noexcept` and `detail::decode_is_noexcept`, whose answer each member's
 exception specification is, the one codecs' verbs `codecs::encode` and `codecs::decode` it calls
 give for the same arguments. Declared here, with no codecs header, so that a curve's own header
 and the signature template declare their members; `<webcpp/crypto/formats.hpp>` defines them.
*/
#ifndef WEBCPP_CRYPTO_DETAIL_FORMAT_MEMBERS_HPP
#define WEBCPP_CRYPTO_DETAIL_FORMAT_MEMBERS_HPP

#include <webcpp/crypto/config.hpp>

namespace webcpp::crypto::detail {

/**
 * Whether `codecs::encode` of `Value` in `Format`, with `Rest`, cannot throw: codecs' verb's own
 * answer, true for every pair of crypto's into its default result or a span (`formats.hpp`
 * defines it).
 *
 * @tparam Format The format's type.
 * @tparam Value The value's type.
 * @tparam Rest The output or the token, if any.
 * @return Whether the call is `noexcept`.
 */
template <class Format, class Value, class... Rest>
consteval bool encode_is_noexcept();

/**
 * Whether `codecs::decode<Value>` of `Input` in `Format` cannot throw: codecs' verb's own answer,
 * true for every pair of crypto's but a key pair whose decode allocates from a memory resource
 * (secp256k1's signing context) (`formats.hpp` defines it).
 *
 * @tparam Value The value's type.
 * @tparam Format The format's type.
 * @tparam Input The input's type.
 * @return Whether the call is `noexcept`.
 */
template <class Value, class Format, class Input>
consteval bool decode_is_noexcept();

}  // namespace webcpp::crypto::detail

#endif  // WEBCPP_CRYPTO_DETAIL_FORMAT_MEMBERS_HPP
