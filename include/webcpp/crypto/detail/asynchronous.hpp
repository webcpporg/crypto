// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

#ifndef WEBCPP_CRYPTO_DETAIL_ASYNCHRONOUS_HPP
#define WEBCPP_CRYPTO_DETAIL_ASYNCHRONOUS_HPP

#include <webcpp/crypto/config.hpp>

#include <boost/system/result.hpp>

#include <type_traits>

namespace webcpp::crypto::detail {

/**
 * Whether `Backend` completes by itself, asynchronously: `backends::browser` alone of the shipped
 * backends, through `async.hpp`'s `async_engine`, specialised below beside the tag `config.hpp`
 * declares, so that every header that reads it sees it without the browser's header.
 *
 * Every synchronous form of an operation on such a backend stops the build with a message that
 * names its `async_` form (design D9), but for the constructions WebCrypto lacks, which name a
 * native backend (`refuse_on_asynchronous_backend`); the AEAD headers and the curves' read
 * it here, with no other dependency.
 *
 * @tparam Backend A backend.
 */
template <class Backend>
inline constexpr bool asynchronous_backend_v = false;

/** The browser's WebCrypto completes by itself (design D1). */
template <>
inline constexpr bool asynchronous_backend_v<backends::browser> = true;

/**
 * Whether the synchronous forms of an operation run on `Backend`: on every backend that does not
 * complete by itself, and on one that completes by itself and waits for itself, the browser's,
 * whose synchronous forms suspend the WebAssembly stack until WebCrypto answers (owner decision
 * 2, amending backend-concepts' D6). Where it is false, a synchronous form stops the build with
 * the message that names its `async_` form.
 *
 * @tparam Backend A backend.
 */
template <class Backend>
inline constexpr bool waits_synchronously_v = !asynchronous_backend_v<Backend>;

/** The browser's synchronous forms suspend until WebCrypto answers (design D4). */
template <>
inline constexpr bool waits_synchronously_v<backends::browser> = true;

/**
 * Whether a synchronous form may wait here, asked by the public member before any check of its
 * inputs: always on a backend that does not complete by itself; the browser's header specialises
 * it with the suspension's refusal, `error::cannot_suspend` (design D5), so that the refusal
 * comes before the guards' errors and the outputs are untouched. The browser's engines ask again,
 * so that a path through them alone refuses too.
 *
 * @tparam Backend A backend whose `waits_synchronously_v` is true.
 */
template <class Backend>
struct synchronous_wait {
    /** Nothing: the backend computes in place. @return Nothing. */
    [[nodiscard]] static boost::system::result<void> allowed() noexcept { return {}; }

    /**
     * Nothing: a key pair may draw its secret before the backend is called. A backend that can
     * tell its runtime lacks its algorithms refuses here, so that the draw is not what fails.
     *
     * @return Nothing.
     */
    [[nodiscard]] static boost::system::result<void> drawable() noexcept { return {}; }
};

/**
 * The refusal of the family `Family` on `Backend`, a backend that completes by itself: its
 * specialisations, generated in `detail/capabilities.hpp` beside the family's other refusals, stop
 * the build naming the backends that have the family.
 *
 * @tparam Family The family.
 * @tparam Backend The backend.
 */
template <class Family, class Backend>
struct asynchronous_refusal;

/**
 * Stops the build: a construction a backend that completes by itself lacks (ChaCha20-Poly1305 and
 * its forms, the secret boxes, the boxes and the sealed box, raw ChaCha20, Poly1305), asked of
 * such a backend (design D6, the controller's ruling "D6 text for constructions WebCrypto lacks,
 * sync and async alike", and T106's: the text names the backends that have the family).
 *
 * Every form of such a construction on such a backend, synchronous or asynchronous, member or
 * free, calls it first after its guard, before any member of the type or its engine is named
 * (ruling P12), so that its text is the build's one message, is written once per family, and
 * names the native backends that have it, generated from the list the family's refusal of the
 * browser names: on the browser's backend in WebCrypto's words, on another in those of a backend
 * that completes by itself. AES-GCM, which WebCrypto has, keeps its own refusal, which names its
 * `async_` form.
 *
 * @tparam Family The construction's family, a `families` tag.
 * @tparam Backend The backend, whose `asynchronous_backend_v` is true.
 */
template <class Family, class Backend>
constexpr void refuse_on_asynchronous_backend() noexcept {
    [[maybe_unused]] asynchronous_refusal<Family, Backend> const refusal{};
}

/**
 * The type whose instantiation is the refusal of `Keypair`'s family for its backend: each
 * key-pair family WebCrypto lacks specialises it in its header, and both its class, where it is
 * named on a backend the family lacks (`family_lacks_backend_v`), and an asynchronous function
 * given such a key pair (`refuse_through_family`, async.hpp) instantiate it, so that the refusal
 * is one message and stands even if the class stopped asserting it (review 11 fix 4).
 *
 * @tparam Keypair A key pair whose family refuses its backend.
 */
template <class Keypair>
struct keypair_refusal {
    static_assert(!std::is_same_v<Keypair, Keypair>,
                  "webcpp::crypto: no keypair_refusal for this key pair: its family's header "
                  "specialises detail::keypair_refusal with the type of its refusal.");
};

}  // namespace webcpp::crypto::detail

#endif  // WEBCPP_CRYPTO_DETAIL_ASYNCHRONOUS_HPP
