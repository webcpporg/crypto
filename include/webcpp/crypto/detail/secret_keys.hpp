// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// The secret-key traits as a public member asks them of a key's engine (backend-concepts design
// D3's and D6's amendments, D9): a member that would take secret key bytes into the backend, or
// give them out, asks these before it asserts the capability it uses, so that a backend whose keys
// never leave it is refused by the trait, in one message, before any capability is named.

#ifndef WEBCPP_CRYPTO_DETAIL_SECRET_KEYS_HPP
#define WEBCPP_CRYPTO_DETAIL_SECRET_KEYS_HPP

#include <webcpp/crypto/detail/capabilities.hpp>
#include <webcpp/crypto/detail/engines.hpp>

namespace webcpp::crypto::detail {

/**
 * Whether secret key bytes may leave `Backend` through `Engine`: the backend's
 * `exports_secret_keys_v` for an engine its header specialises (`specialized_engine_v`); true for
 * the family's primary engine, whose generated refusal speaks first, and for a test's unmarked
 * stand-in, taken at its word.
 *
 * @tparam Engine The key's engine.
 * @tparam Backend Its backend.
 */
template <class Engine, class Backend>
inline constexpr bool secret_keys_leave_v =
    !specialized_engine_v<Engine> || exports_secret_keys_v<Backend>;

/**
 * Whether secret key bytes may enter `Backend` through `Engine`: the backend's
 * `imports_secret_keys_v` for an engine its header specialises, true otherwise, as
 * @ref secret_keys_leave_v.
 *
 * @tparam Engine The key's engine.
 * @tparam Backend Its backend.
 */
template <class Engine, class Backend>
inline constexpr bool secret_keys_enter_v =
    !specialized_engine_v<Engine> || imports_secret_keys_v<Backend>;

}  // namespace webcpp::crypto::detail

#endif  // WEBCPP_CRYPTO_DETAIL_SECRET_KEYS_HPP
