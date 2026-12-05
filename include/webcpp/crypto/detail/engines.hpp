// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

#ifndef WEBCPP_CRYPTO_DETAIL_ENGINES_HPP
#define WEBCPP_CRYPTO_DETAIL_ENGINES_HPP

#include <webcpp/crypto/config.hpp>

#include <cstddef>

namespace webcpp::crypto::detail {

/** False for every `T`: a `static_assert` on it fires only where its template is instantiated. */
template <class T>
inline constexpr bool dependent_false = false;

/**
 * The specialisation marker (design D5, R7): true for an engine a backend's header specialises
 * to do the work, which the header states beside the specialisation; false for a family's
 * refusing primary and for a backend's own refusal (BearSSL's `block_engine`), which are no
 * capability even where their bodies happen to meet a concept. `capabilities_test` counts an
 * engine against the table only where the marker is true.
 *
 * It is a variable template beside the engine, not a member: reading a member instantiates the
 * class, and a refusing primary's body is its refusal, which would stop the build of the check
 * itself.
 *
 * @tparam Engine An engine type, which this never instantiates.
 */
template <class Engine>
inline constexpr bool specialized_engine_v = false;

/**
 * Whether a public member may call `Engine` for a capability that the engine has when `Has` (its
 * concept, design D9): always for an engine no backend's header specialises, the family's primary,
 * whose generated refusal speaks first, or a test's unmarked stand-in, taken at its word; for a
 * specialised one, when it has the capability. A member asserts the concept itself, so that the
 * compiler names the operation an engine lacks, and reads this to call the engine only where the
 * assertion holds, so that its message is the build's one.
 *
 * @tparam Engine An engine type.
 * @tparam Has Whether it meets the capability's concept.
 */
template <class Engine, bool Has>
inline constexpr bool capability_usable_v = !specialized_engine_v<Engine> || Has;

/**
 * What a backend's header specialises, per algorithm: a state, which an object stores and
 * which never refuses, and an engine, used only inside the algorithm's member functions. The
 * family's header defines both primaries: an empty state, and an engine whose body is the
 * family's generated refusal (`detail/capabilities.hpp`), which a backend reaches where its
 * header does not specialise the engine: one without the algorithm is refused, naming the
 * backends that have it; the default, not linked, says the Jamfile line that links it and the
 * type that names another backend; one whose header is not included is told to include it.
 *
 * Tip: `ciphers::gcm<aes256<backends::bearssl>>` reads
 * `ciphers::aes256<backends::bearssl>::key_size`, which instantiates the class and its members'
 * types, so a refusal in the block cipher's state would refuse BearSSL's GCM too.
 */
template <class Backend, std::size_t KeySize>
struct block_state;
/** The work of the AES block cipher on a backend (see @ref block_state). */
template <class Backend, std::size_t KeySize>
struct block_engine;
/** What a `ciphers::gcm` stores (see @ref block_state). */
template <class Backend, std::size_t KeySize>
struct gcm_state;
/** The work of GCM on a backend (see @ref block_state). */
template <class Backend, std::size_t KeySize>
struct gcm_engine;
/**
 * What a `ciphers::basic_chacha20_poly1305` of the family `Family` stores (see @ref block_state).
 */
template <class Family, class Backend>
struct aead_state;
/**
 * The work of a `ciphers::basic_chacha20_poly1305` of the family `Family` on a backend, whose
 * specialisation provides `init(state&, key)`, `seal(state&, nonce, associated_data, data, tag&)`,
 * `open(state&, nonce, associated_data, data, tag const&)`, `move(to, from)` and `reset(state&)`
 * (see @ref block_state).
 */
template <class Family, class Backend>
struct aead_engine;

/**
 * What a `secret_key_encryption::basic_secretbox` of the family `Family` stores (see
 * @ref block_state).
 */
template <class Family, class Backend>
struct secretbox_state;

/**
 * The work of a `secret_key_encryption::basic_secretbox` of the family `Family` on a backend,
 * whose specialisation provides `init(state&, key)`, `seal(state&, nonce, data, tag&)`,
 * `open(state&, nonce, data, tag const&)`, `move(to, from)` and `reset(state&)`, with no
 * associated data (see @ref block_state).
 */
template <class Family, class Backend>
struct secretbox_engine;

/** What a `ciphers::basic_chacha20` of the family `Family` stores (see @ref block_state). */
template <class Family, class Backend>
struct stream_state;

/**
 * The work of a `ciphers::basic_chacha20` of the family `Family` on a backend, whose
 * specialisation provides `init(state&, key)`, `apply(state&, nonce, initial_counter, data)` (the
 * nonce a span of the family's `nonce_size`, the counter its `counter_type`, the data non-empty and
 * within the counter), `move(to, from)` and `reset(state&)` (see @ref block_state).
 */
template <class Family, class Backend>
struct stream_engine;

/**
 * The work of an `authenticators::poly1305` on a backend, whose specialisation provides one static
 * function and no state, since no object keeps a key (design D14, R21):
 * `authenticate(key, message, tag)`, `noexcept`, the key a span of 32 bytes, the message of any
 * length, the tag a span of 16 bytes it writes, called with checked sizes (see @ref block_state).
 */
template <class Family, class Backend>
struct authenticator_engine;

/**
 * The work of a secp256k1 capability on a backend (design D8), one specialisation per tag of
 * `backend::secp256k1_capabilities` in the backend's header, which asserts each against its
 * concept. No primary is defined: secp256k1 has one backend, and its functions refuse any other
 * with the family's generated refusal (`secp256k1_refuses_others`) before they name an engine.
 */
template <class Capability, class Backend>
struct secp256k1_engine;

/**
 * Reads a backend's canary with a volatile load, which no linker can drop: a program built
 * without the backend's library, or with one of another commit or configuration, then
 * fails to link, naming the canary.
 *
 * @param canary_byte The canary's symbol.
 */
inline void read_canary(char const volatile& canary_byte) noexcept {
    // The volatile glvalue is converted to a value: a discarded one is not read by gcc
    // ("conversion to void will not access object").
    char const canary_copy = canary_byte;
    static_cast<void>(canary_copy);
}

}  // namespace webcpp::crypto::detail

#endif  // WEBCPP_CRYPTO_DETAIL_ENGINES_HPP
