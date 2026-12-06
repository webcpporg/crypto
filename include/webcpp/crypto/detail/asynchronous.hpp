// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

#ifndef WEBCPP_CRYPTO_DETAIL_ASYNCHRONOUS_HPP
#define WEBCPP_CRYPTO_DETAIL_ASYNCHRONOUS_HPP

#include <webcpp/crypto/config.hpp>

#include <boost/system/result.hpp>

namespace webcpp::crypto::detail {

/**
 * Whether `Backend` completes by itself, asynchronously: `backends::browser` alone of the shipped
 * backends, through `async.hpp`'s `async_engine`, specialised below beside the tag `config.hpp`
 * declares, so that every header that reads it sees it without the browser's header.
 *
 * Every synchronous form of an operation on such a backend stops the build with a message that
 * names its `async_` form (design D9), but for the constructions WebCrypto lacks, which name a
 * native backend (`refuse_aead_on_asynchronous_backend`); the AEAD headers and the curves' read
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
};

/**
 * Stops the build: a construction WebCrypto lacks (ChaCha20-Poly1305 and its forms, the secret
 * boxes, crypto_box), asked of a backend that completes by itself (design D6, the controller's
 * ruling "D6 text for constructions WebCrypto lacks, sync and async alike").
 *
 * Every form of such a construction on such a backend, synchronous or asynchronous, member or
 * free, calls it first after its guard, before any member of the type or its engine is named
 * (ruling P12), so that its text is the build's one message, is written once, and points to a
 * native backend: no form of these constructions, synchronous or asynchronous, completes there,
 * and its text says so. AES-GCM, which WebCrypto has, keeps its own refusal, which names its
 * `async_` form.
 *
 * @tparam Backend The backend, whose `asynchronous_backend_v` is true.
 */
template <class Backend>
constexpr void refuse_aead_on_asynchronous_backend() noexcept {
    static_assert(!asynchronous_backend_v<Backend>,
                  "webcpp::crypto: WebCrypto has no ChaCha20-Poly1305, XChaCha20-Poly1305, "
                  "secret box or crypto_box: no form of them, synchronous or asynchronous, runs on "
                  "the browser's backend; name a native backend for them. On the browser's backend "
                  "only AES-GCM seals and opens.");
}

/**
 * Stops the build: RFC 8439's raw stream cipher, which WebCrypto lacks, asked of a backend that
 * completes by itself (design D6, R10).
 *
 * Every member of `ciphers::basic_chacha20`, synchronous or asynchronous, calls it first after its
 * guard; the free forms, which name no backend, reach it through the member they call, so that its
 * text is the build's one message for every form.
 *
 * @tparam Backend The backend, whose `asynchronous_backend_v` is true.
 */
template <class Backend>
constexpr void refuse_stream_cipher_on_asynchronous_backend() noexcept {
    static_assert(!asynchronous_backend_v<Backend>,
                  "webcpp::crypto: WebCrypto has no ChaCha20: no form of the raw stream cipher, "
                  "synchronous or asynchronous, runs on the browser's backend; name a native "
                  "backend for it.");
}

/**
 * Stops the build: RFC 8439's Poly1305, which WebCrypto lacks, asked of a backend that completes
 * by itself (design D15).
 *
 * Every static member of `authenticators::poly1305`, synchronous or asynchronous, calls it first
 * after its guard; the free forms, which name the algorithm and call its member, reach it through
 * the member, so that its text is the build's one message for every form.
 *
 * @tparam Backend The backend, whose `asynchronous_backend_v` is true.
 */
template <class Backend>
constexpr void refuse_single_use_key_authenticator_on_asynchronous_backend() noexcept {
    static_assert(!asynchronous_backend_v<Backend>,
                  "webcpp::crypto: WebCrypto has no Poly1305: no form of the single-use key "
                  "authenticator, synchronous or asynchronous, runs on the browser's backend; "
                  "name a native backend for it.");
}

}  // namespace webcpp::crypto::detail

#endif  // WEBCPP_CRYPTO_DETAIL_ASYNCHRONOUS_HPP
