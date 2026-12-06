// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

#ifndef WEBCPP_CRYPTO_DETAIL_BACKEND_COMMON_HPP
#define WEBCPP_CRYPTO_DETAIL_BACKEND_COMMON_HPP

#include <boost/system/result.hpp>

#include <concepts>

/**
 * The capability concepts: what crypto's public types require of the engines of the backends
 * crypto ships, an internal contract (design D1, D10). Each concept is named after the
 * capability, never after a backend, and is a conjunction of the shared requirements
 * (`stateful_engine`, `keyed_init`) and one requires-expression that lists the operations, so that
 * a compiler names the requirement an engine fails.
 *
 * What every capability shares (design D2), beyond what a concept checks:
 *
 * - Timing guard: the public function holds `detail::timing_guard`; an engine function never holds
 *   one and never calls a public function.
 * - Allocation: an engine never allocates through the C++ heap or a program's allocator; a backend
 *   library's own allocations are the backend's, named in its table row; a failed allocation
 *   inside the library is `backend_failure` or `errc::not_enough_memory`, never an exception.
 * - Thread safety: engine functions may run concurrently on distinct states; a backend's global
 *   initialisation is idempotent, thread-safe and done by the engine.
 * - Wiping: `reset` wipes every secret the state holds and releases any handle; `move` leaves the
 *   source as `reset` does; a secret written into a caller's span is written only on success.
 * - Canary: an engine reads its backend's canary before its first library call.
 * - Errors: values of `crypto::error` only, never an exception.
 */
namespace webcpp::crypto::detail::backend {

/** An operation's result where it can fail and returns nothing. */
template <class T>
concept fallible = std::same_as<T, boost::system::result<void>>;

/**
 * An engine whose objects keep a state: `typename Engine::state`, with `move(target, source)`
 * leaving the source as `reset` leaves it, and `reset(state)` wiping it, both `noexcept`.
 */
template <class Engine>
concept stateful_engine = requires(Engine::state& target_state, Engine::state& source_state) {
    { Engine::move(target_state, source_state) } noexcept -> std::same_as<void>;
    { Engine::reset(target_state) } noexcept -> std::same_as<void>;
};

}  // namespace webcpp::crypto::detail::backend

#endif  // WEBCPP_CRYPTO_DETAIL_BACKEND_COMMON_HPP
