// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

/**
 The asynchronous family (design D23), webcpp::hash's `<webcpp/hash/async.hpp>`'s twin: each
 function an Asio asynchronous operation in webcpp::asio's model, initiated through
 `async_initiate`, so that one call works with a callback, `use_awaitable`, Cobalt's `use_op`,
 `deferred`, `as_tuple`, `use_future` and every other completion token. An operation that returns
 a value completes with `void(boost::system::error_code, T)`, the value second, and on an error
 the empty object a move leaves (a `secure::secret<N>`, a signature or an array of zeros, a `gcm` or
 a key pair without a key, whose every member refuses with `invalid_state`); one without a value
 completes with `void(boost::system::error_code)`.

 - The cheap functions exist on every target, for the algorithms the browser's WebCrypto has,
   and, on a native backend, for every AEAD and box (design D6). Each takes the executor its
   completion is posted to first. On a synchronous backend, their
   default, they run the synchronous call when the operation is initiated (its guards and its
   work, on the thread that initiates it: the caller's for a callback or `use_awaitable`, the one
   that launches the operation for `deferred`) and complete through a post to that executor,
   whence the completion reaches the handler's associated executor, never inside the initiating
   call.
   - AES-GCM: `async_from_key`, `secret_key_encryption::aead::async_seal` and `async_open`, over
     `ciphers::gcm`, on every backend, the browser's included.
   - The AEADs and boxes WebCrypto lacks, on a native backend: `async_from_key`,
     `secret_key_encryption::aead::async_seal` and `async_open` for ChaCha20-Poly1305 and its
     forms; `async_from_key` for a secret box, and the box forms
     `secret_key_encryption::async_seal` and `async_open` for a secret box and a crypto_box. On a
     backend that completes by itself each stops the build, as its synchronous form does: only
     AES-GCM seals and opens there.
   - ChaCha20, RFC 8439's raw stream cipher, which WebCrypto lacks, on a native backend:
     `async_from_key` and `unauthenticated_encryption::async_apply_keystream`, over
     `ciphers::basic_chacha20`; on a backend that completes by itself each stops the build, as
     its synchronous form does.
   - Poly1305, RFC 8439's one-time authenticator, which WebCrypto lacks, on a native backend:
     `single_use_key_authentication::async_authenticate` and `async_verify`, over
     `authenticators::poly1305`'s static `authenticate` and `verify`; on a backend that completes
     by itself each stops the build, as its synchronous form does.
   - Ed25519: `async_from_secret` (a key pair from its seed), `async_generate`,
     `async_sign(executor, key_pair, crypto::signing_schemes::eddsa, message, token)` and
     `async_verify(executor, crypto::signing_schemes::eddsa,
 crypto::verification_policies::canonical, signature, message, public_key, token)`, over
 `curves::ed25519::basic_keypair::sign` and `crypto::verify`, with their inputs: the message itself,
 never a digest, the typed `curves::ed25519::signature` and the typed `curves::ed25519::public_key`.
 Under `crypto::signing_schemes::eddsa_prehashed` (Ed25519ph), the same functions take
 `crypto::signing_schemes::prehashed{digest}`, the message's SHA-512, on a native backend alone:
 WebCrypto has no Ed25519ph, and the browser's backend stops the build. A key pair of an algorithm
 WebCrypto lacks (secp256k1) is not here: call its own `sign`.
   - X25519: `async_from_secret` (a key pair from its secret key), `async_generate` and
     `async_agree(executor, key_pair, peer_public_key, token)`, over
     `curves::x25519::basic_keypair::agree`, the peer's key a `curves::x25519::public_key`.
   - P-256: `async_from_secret` (a key pair from its secret scalar), `async_generate`,
     `async_sign(executor, key_pair, crypto::signing_schemes::ecdsa_sha256, input, token)` and
     `async_verify(executor, crypto::signing_schemes::ecdsa_sha256, policy, signature, input,
 public_key, token)`, the policy `crypto::verification_policies::low_s_only` or `any_s`, ECDSA over
 `curves::p256::basic_keypair::sign` and `crypto::verify`, with their inputs: the typed
 `curves::p256::ecdsa_signature`, and the message, hashed with SHA-256, as WebCrypto's ECDSA with
 SHA-256 hashes it, or `crypto::signing_schemes::prehashed{digest}` (which the browser's backend,
 with no prehash mode, will refuse at compile time); and `async_agree`, ECDH's raw x coordinate
 (WebCrypto's `deriveBits`), over `curves::p256::basic_keypair::agree`.
 - The heavy functions (design D32's list) take the work executor first (a
   `webcpp::asio::thread_pool`'s): they check their guards on the caller's thread, run the work on
   the work executor and complete on the handler's associated executor, with webcpp::hash's
   cancellation rules (`detail/heavy.hpp`). They exist only where the build has threads
   (`WEBCPP_CRYPTO_HAS_THREADS`); elsewhere each name refuses at compile time.

 Each cheap function has its member form (design D9):
 `K::async_from_secret(executor, secret_bytes, token)`,
 `C::async_from_key(executor, key_bytes, token)`, `K::async_generate(executor, token)`,
 `key_pair.async_sign(executor, scheme, input, token)`,
 `key_pair.async_agree(executor, peer, token)` (X25519, P-256),
 `public_key.async_verify(executor, scheme, policy, signature, input, token)`, every AEAD's
 and box's `aead.async_seal` and `aead.async_open`, ChaCha20's
 `cipher.async_apply_keystream(executor, nonce, data, initial_counter, token)`, and Poly1305's
 static `A::async_authenticate(executor, key, message, token)` and
 `A::async_verify(executor, key, message, tag, token)`, which have no object. The classes declare
 them and this header defines them, so that a curve's or a cipher's header never includes Asio; the
 free function calls the member, which runs the synchronous member, so that the four forms of an
 operation share their guards, refusals and errors.

 The default backend of each is the synchronous function's, `default_async_backend_t<Family>`,
 `default_backend_t<Family>` on every target, Emscripten included: the browser's backend is used
 only where a type names it, so that one program gives the same bytes on every target.

 What a call reads (the object and the bytes its inputs view) is the caller's until the
 completion: a synchronous backend reads it before the call returns, the browser's later.

 The header needs webcpp::asio, `<library>/webcpp/asio//asio` in the program's Jamfile, which
 `<webcpp/crypto.hpp>` does not bring: include it by itself.

 @code
 // exe app : app.cpp /webcpp/crypto//crypto /webcpp/crypto//gcm-default /webcpp/asio//asio ;
 namespace asio = webcpp::asio;
 namespace crypto = webcpp::crypto;
 using gcm = crypto::ciphers::gcm<crypto::ciphers::aes256<>>;

 // A coroutine makes a key and seals in place on the default backend; each completion, the error
 // code and the value, is posted to the coroutine's executor.
 asio::awaitable<void> seal_message(std::span<std::uint8_t const> key,
                                    std::span<std::uint8_t const> nonce,
                                    std::span<std::uint8_t const> associated_data,
                                    std::span<std::uint8_t> data) {
     auto const executor = co_await asio::this_coro::executor;
     auto [made_code, aead] =
         co_await crypto::async_from_key<gcm>(executor, key, asio::as_tuple(asio::use_awaitable));
     if (made_code) { co_return; }
     auto [code, tag] = co_await crypto::secret_key_encryption::aead::async_seal(
         executor, aead, nonce, associated_data, data, asio::as_tuple(asio::use_awaitable));
     // `data` holds the ciphertext and `tag` the tag when `code` is clear.
 }
 @endcode

 @see "Asynchronous calls", in the guide.
*/
#ifndef WEBCPP_CRYPTO_ASYNC_HPP
#define WEBCPP_CRYPTO_ASYNC_HPP

#include <webcpp/crypto/config.hpp>

#include <webcpp/crypto/authenticators/poly1305.hpp>
#include <webcpp/crypto/ciphers/aead.hpp>
#include <webcpp/crypto/ciphers/gcm.hpp>
#include <webcpp/crypto/ciphers/stream_cipher.hpp>
#include <webcpp/crypto/curves/ed25519.hpp>
#include <webcpp/crypto/curves/p256.hpp>
#include <webcpp/crypto/curves/x25519.hpp>
#include <webcpp/crypto/detail/async_access.hpp>
#include <webcpp/crypto/detail/backend/asynchronous.hpp>
#include <webcpp/crypto/detail/capabilities.hpp>
#include <webcpp/crypto/detail/defaults.hpp>
#include <webcpp/crypto/detail/heavy.hpp>
#include <webcpp/crypto/keypair.hpp>
#include <webcpp/crypto/public_key_encryption/box.hpp>
#include <webcpp/crypto/public_key_encryption/hpke.hpp>
#include <webcpp/crypto/secret_key_encryption/aead.hpp>
#include <webcpp/crypto/secret_key_encryption/authenticated_box.hpp>
#include <webcpp/crypto/secret_key_encryption/secretbox.hpp>
#include <webcpp/crypto/signing.hpp>
#include <webcpp/crypto/single_use_key_authentication/authenticator.hpp>
#include <webcpp/crypto/unauthenticated_encryption/stream_cipher.hpp>
#include <webcpp/secure/secret.hpp>
#include <webcpp/secure/timing_guard.hpp>

#include <webcpp/asio/append.hpp>
#include <webcpp/asio/async_result.hpp>
#include <webcpp/asio/cancellation_state.hpp>
#include <webcpp/asio/compose.hpp>
#include <webcpp/asio/post.hpp>

#include <boost/system/error_code.hpp>
#include <boost/system/result.hpp>

#include <array>
#include <concepts>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <span>
#include <tuple>
#include <type_traits>
#include <utility>

namespace webcpp::crypto {

namespace detail {

/**
 * The operations of a backend that completes by itself: part B specialises it for
 * `backends::browser`, and the tests' opaque backend (`test/backends/opaque.hpp`) does too.
 * Declared only: no synchronous backend reaches it.
 *
 * Each asynchronous function whose backend satisfies @ref asynchronous_backend_v calls one static
 * member function of the specialisation and returns its result, the completion token's
 * `async_result`. The shape is the same for every one: the executor the completion is posted to
 * first, the function's other arguments as the public function takes them, the completion token
 * last, forwarded (`std::forward<CompletionToken>(token)`); the function's explicit template
 * arguments, other than the backend, go to a member template of the same name:
 * - `from_secret<Keypair>(executor, secret_bytes, token)`: a key pair from its secret bytes;
 * - `from_key<Cipher>(executor, key_bytes, token)`: AES-GCM from its key;
 * - `generate<Keypair>(executor, token)`;
 * - `seal(executor, aead, nonce_bytes, associated_data_bytes, data_bytes, token)` and
 *   `open(executor, aead, nonce_bytes, associated_data_bytes, data_bytes, tag_bytes, token)`,
 *   for AES-GCM, the one AEAD WebCrypto has: every other AEAD and box refuses a backend that
 *   completes by itself before it names this struct (design D6);
 * - `sign(executor, key_pair, scheme, input, token)`: the scheme tag (`eddsa_t` for Ed25519,
 *   `ecdsa_sha256_t` for P-256) and the message itself, as `std::span<std::uint8_t const>`,
 *   which for P-256 the engine hashes with SHA-256, as WebCrypto's ECDSA does (a marker never
 *   reaches it: `can_sign` refuses one on a backend that completes by itself);
 * - `verify(executor, scheme, policy, signature, input, public_key, token)`: for Ed25519, the
 *   policy `verification_policies::canonical_t`, its signature `curves::ed25519::signature`, its
 *   message span and its key `curves::ed25519::public_key`, by value; for P-256, the policy
 *   `verification_policies::low_s_only_t` or `any_s_t`, which crypto has applied to the public
 *   signature before the engine is named (`p256_engine_verify_initiation`: a high S under
 *   `low_s_only` completes with `invalid_signature`, the engine never called), its signature
 * `curves::p256::ecdsa_signature`, by value, its key P-256's `basic_public_key` and the message
 * itself, as `std::span<std::uint8_t const>`, which the engine hashes with SHA-256;
 * - `agree(executor, key_pair, peer_public_key, token)` for X25519 and for P-256, its key pair
 *   and its peer's key the curve's types.
 * A signature's input reaches the engine as a view, by value (`detail::kept_input`), never as a
 * reference to the caller's argument, which may be a temporary that a `deferred` operation
 * outlives; the engine keeps by reference only the objects the public function takes by reference
 * (a key pair, a public key, an AEAD), which, with the bytes the views hold, are the caller's
 * until the completion, as the public functions say.
 * The signatures of the completions are the public functions'. The function's guard
 * (`webcpp::secure::timing_guard`, secure's guard) is held by the public function (the member, and
 * the free function that calls it) before it calls the engine.
 * These shapes are the asynchronous capability concepts of `detail/backend/asynchronous.hpp`
 * (`async_import_secret`, `async_import_key`, `async_generate`, `async_seal`, `async_open`,
 * `async_sign`, `async_verify`, `async_agree`); there is no asynchronous export: a backend that
 * completes by itself keeps every key non-extractable, so its keys never leave it and there is no
 * export to give.
 *
 * @tparam Backend A backend that completes by itself, part B's `backends::browser` or the tests'
 * opaque backend, whose @ref asynchronous_backend_v is true.
 */
template <class Backend>
struct async_engine;

/**
 * The initiation of a cheap function on a synchronous backend: runs the synchronous call (its
 * guards first) when the operation is initiated and posts the completion, its result split by @ref
 * completion_of, to `completion_executor`, whence it reaches the handler's associated executor; the
 * post's storage is the handler's associated allocator's.
 */
struct post_initiation {
    /**
     * Runs `bound_call` and posts `completion_handler` with its error code and, for a call that
     * returns a value, the value, or on an error the empty one (ruling R-A3).
     *
     * @param completion_handler The completion handler.
     * @param completion_executor The executor the completion is posted to.
     * @param bound_call The synchronous call, bound to its arguments.
     */
    template <class Handler, class Executor, class Operation>
    void operator()(Handler&& completion_handler, Executor const& completion_executor,
                    Operation bound_call) const {
        deliver(std::forward<Handler>(completion_handler), completion_executor, bound_call());
    }

private:
    // A call without a value completes with its error code alone.
    template <class Handler, class Executor>
    static void deliver(Handler&& completion_handler, Executor const& completion_executor,
                        boost::system::result<void> const& call_result) {
        boost::system::error_code const completion_code =
            call_result ? boost::system::error_code{} : call_result.error();
        webcpp::asio::post(
            completion_executor,
            webcpp::asio::append(std::forward<Handler>(completion_handler), completion_code));
    }

    // A call with a value completes with it, or on an error with the empty one.
    template <class Handler, class Executor, class Value>
        requires(!std::is_void_v<Value>)
    static void deliver(Handler&& completion_handler, Executor const& completion_executor,
                        boost::system::result<Value>&& call_result) {
        if (call_result) {
            webcpp::asio::post(
                completion_executor,
                webcpp::asio::append(std::forward<Handler>(completion_handler),
                                     boost::system::error_code{}, *std::move(call_result)));
        } else {
            webcpp::asio::post(
                completion_executor,
                webcpp::asio::append(std::forward<Handler>(completion_handler), call_result.error(),
                                     async_access::empty<Value>()));
        }
    }
};

/**
 * Initiates a cheap function on a synchronous backend (design D23): runs `bound_call()` when the
 * operation is initiated (on the initiating thread; for `deferred`, when the deferred operation
 * is launched), and completes through a post to `completion_executor`, never inside the call,
 * with `bound_call()`'s result split into its error code and its value.
 *
 * @tparam CompletionToken Any completion token, of signature `completion_of<R>::type`, `R`
 * `bound_call()`'s result.
 * @param completion_executor The executor the completion is posted to, whence it reaches the
 * handler's associated executor.
 * @param completion_token The completion token.
 * @param bound_call The synchronous call, bound to its arguments: a `noexcept` call without
 * arguments returning `boost::system::result<T>` or `boost::system::result<void>`, called once.
 * @return What the completion token's `async_result` gives.
 */
template <class CompletionToken, class Executor, class Operation>
auto complete_by_post(Executor const& completion_executor, CompletionToken& completion_token,
                      Operation bound_call) {
    static_assert(std::is_nothrow_invocable_v<Operation&>,
                  "webcpp::crypto: an asynchronous operation's call reports its errors as values");
    using signature = completion_of<std::invoke_result_t<Operation&>>::type;
    return webcpp::asio_backend::async_initiate<CompletionToken, signature>(
        post_initiation{}, completion_token, completion_executor, std::move(bound_call));
}

/**
 * The completion of an asynchronous operation whose engine lacks its form (design D9), after the
 * assertion that names the form stopped the build: never compiled into a program, it gives the
 * completion token the signature the operation has, so that the assertion is the build's only
 * error.
 *
 * @tparam Result The operation's result, `boost::system::result<T>` or
 * `boost::system::result<void>`.
 * @param completion_executor The executor the completion would be posted to.
 * @param completion_token The completion token.
 * @return What the completion token's `async_result` gives.
 */
template <class Result, class Executor, class CompletionToken>
auto refused_by_engine(Executor const& completion_executor, CompletionToken& completion_token) {
    return complete_by_post(completion_executor, completion_token,
                            []() noexcept { return Result(error::backend_failure); });
}

/**
 * The initiation of P-256's `async_verify` on a backend that completes by itself: the verification
 * policy is applied to the public signature first, as the synchronous `verify` applies it before
 * any backend call (design D9), so that a signature it refuses, a high S under `low_s_only` or an r
 * or an s out of range, completes with `invalid_signature` through a post to the executor and the
 * engine is never called; any other is given to the engine's `verify` with the concrete handler.
 * Both arms take the same handler, so the completion token's `async_result` is the one of
 * `void(boost::system::error_code)` whatever the arm.
 *
 * @tparam Backend The backend that completes by itself.
 */
template <class Backend>
struct p256_engine_verify_initiation {
    /**
     * Applies the policy, then posts the refusal or calls the engine.
     *
     * @param completion_handler The completion handler.
     * @param completion_executor The executor the completion is posted to.
     * @param verification_policy `verification_policies::low_s_only` or `any_s`.
     * @param signature_value The signature, copied into the operation.
     * @param signing_input The message's view, kept by value.
     * @param public_key The caller's key, which is the caller's until the completion.
     */
    template <class Handler, class Executor, class Policy, class Signature, class Input,
              class PublicKey>
    void operator()(Handler&& completion_handler, Executor const& completion_executor,
                    Policy verification_policy, Signature const& signature_value,
                    Input signing_input, PublicKey const* public_key) const {
        if (!p256_policy_admits<Policy>(signature_value.bytes())) {
            boost::system::error_code const refused = error::invalid_signature;
            webcpp::asio::post(
                completion_executor,
                webcpp::asio::append(std::forward<Handler>(completion_handler), refused));
            return;
        }
        constexpr bool verifies =
            detail::backend::async_verify<async_engine<Backend>, signing_schemes::ecdsa_sha256_t,
                                          Policy, Signature, PublicKey, Executor, Handler>;
        static_assert(verifies,
                      "webcpp::crypto: this backend completes by itself, and its engine has no "
                      "async_verify: async_verify is not available on it.");
        if constexpr (verifies) {
            async_engine<Backend>::verify(completion_executor, signing_schemes::ecdsa_sha256,
                                          verification_policy, signature_value, signing_input,
                                          *public_key, std::forward<Handler>(completion_handler));
        } else {
            // Never compiled into a program: the assertion above stopped the build.
            boost::system::error_code const refused = error::backend_failure;
            webcpp::asio::post(
                completion_executor,
                webcpp::asio::append(std::forward<Handler>(completion_handler), refused));
        }
    }
};

/** Whether `Type` is an AES-GCM, `ciphers::gcm<Cipher>`. */
template <class Type>
inline constexpr bool is_gcm_v = false;

template <class Cipher>
inline constexpr bool is_gcm_v<ciphers::gcm<Cipher>> = true;

/** Whether `Type` is a secret box, `secret_key_encryption::basic_secretbox<Family, Backend>`. */
template <class Type>
inline constexpr bool is_secretbox_v = false;

template <class Family, class Backend>
inline constexpr bool is_secretbox_v<secret_key_encryption::basic_secretbox<Family, Backend>> =
    true;

/**
 * Whether the asynchronous forms of an AEAD or a box refuse it (design D6, ruling P12): its
 * backend completes by itself, as the browser's does, and it is not AES-GCM, the one AEAD
 * WebCrypto has.
 *
 * @tparam Type A `secret_key_encryption::aead::cipher` or a
 * `secret_key_encryption::authenticated_box`, its qualifiers and reference ignored (a const
 * `gcm` is AES-GCM); a type that names no backend (a stream cipher of another shape) is not
 * refused here, its own member decides.
 */
template <class Type>
inline constexpr bool refuses_async_aead_v = false;

template <class Type>
    requires requires { typename std::remove_cvref_t<Type>::backend_type; }
inline constexpr bool refuses_async_aead_v<Type> =
    !is_gcm_v<std::remove_cvref_t<Type>> &&
    asynchronous_backend_v<typename std::remove_cvref_t<Type>::backend_type>;

/** Whether `Type` is ChaCha20, `ciphers::basic_chacha20<Family, Backend>`. */
template <class Type>
inline constexpr bool is_chacha20_v = false;

template <class Family, class Backend>
inline constexpr bool is_chacha20_v<ciphers::basic_chacha20<Family, Backend>> = true;

/**
 * Whether `async_from_key` refuses a stream cipher (design D6, R10): ChaCha20 on a backend that
 * completes by itself, which WebCrypto lacks. A stream cipher of another shape names no backend
 * (owner decision 7): its own member decides.
 *
 * @tparam Type A type, its qualifiers and reference ignored.
 */
template <class Type>
inline constexpr bool refuses_async_stream_cipher_v = false;

template <class Type>
    requires is_chacha20_v<std::remove_cvref_t<Type>>
inline constexpr bool refuses_async_stream_cipher_v<Type> =
    asynchronous_backend_v<typename std::remove_cvref_t<Type>::backend_type>;

/** Whether `Type` is an Ed25519 key pair, `curves::ed25519::basic_keypair<Backend>`. */
template <class Type>
inline constexpr bool is_ed25519_keypair_v = false;

template <class Backend>
inline constexpr bool is_ed25519_keypair_v<curves::ed25519::basic_keypair<Backend>> = true;

/** Whether `Type` is a P-256 key pair, `curves::p256::basic_keypair<Backend>`. */
template <class Type>
inline constexpr bool is_p256_keypair_v = false;

template <class Backend>
inline constexpr bool is_p256_keypair_v<curves::p256::basic_keypair<Backend>> = true;

/** Whether `Type` is an X25519 key pair, `curves::x25519::basic_keypair<Backend>`. */
template <class Type>
inline constexpr bool is_x25519_keypair_v = false;

template <class Backend>
inline constexpr bool is_x25519_keypair_v<curves::x25519::basic_keypair<Backend>> = true;

/** Whether `Type` is a key pair of an algorithm WebCrypto has: Ed25519's, X25519's or P-256's. */
template <class Type>
inline constexpr bool is_webcrypto_keypair_v =
    is_ed25519_keypair_v<Type> || is_x25519_keypair_v<Type> || is_p256_keypair_v<Type>;

/**
 * The refusal of `Keypair`'s family, asserted where it is instantiated: the instantiation of
 * `keypair_refusal<Keypair>::type`, which refuse_through_family makes.
 *
 * @tparam Keypair A key pair whose `family_refuses_backend_v` is true.
 */
template <class Keypair>
struct family_refusal_of {
    // The family's refusal itself, keypair_refusal's type, which the class instantiates too: one
    // message, and a refusal even if the class stopped asserting it (review 11 fix 4). In a
    // class, not in refuse_through_family's body: a failed instantiation there made clang mark
    // the function invalid, and a second asynchronous form given the key pair then added "no
    // matching function" (review 11 fix 5).
    static_assert(sizeof(typename keypair_refusal<Keypair>::type) != 0);
};

/**
 * Stops the build through the key pair's family: instantiates the type of its family's refusal
 * of its backend, `keypair_refusal<Keypair>::type`, the one message; nothing of its own is said.
 *
 * @tparam Keypair A key pair whose `family_refuses_backend_v` is true (detail/capabilities.hpp,
 * generated for every key-pair family WebCrypto lacks).
 */
template <class Keypair>
constexpr void refuse_through_family() noexcept {
    [[maybe_unused]] family_refusal_of<Keypair> const refusal{};
}

/** Whether `Type` is a P-256 public key, `curves::p256::basic_public_key<Backend>`. */
template <class Type>
inline constexpr bool is_p256_public_key_v = false;

template <class Backend>
inline constexpr bool is_p256_public_key_v<curves::p256::basic_public_key<Backend>> = true;

/**
 * Whether an `async_verify` of `Scheme` against the public key `Key` exists: `eddsa_t` and
 * `eddsa_prehashed_t` against an Ed25519 public key, `ecdsa_sha256_t` against a P-256 public key;
 * the catch-all `async_verify` steps aside where it is true.
 *
 * @tparam Scheme A scheme tag.
 * @tparam Key The public key's type, without its reference and qualifiers.
 */
template <class Scheme, class Key>
inline constexpr bool has_async_verifier_v =
    ((std::is_same_v<Scheme, signing_schemes::eddsa_t> ||
      std::is_same_v<Scheme, signing_schemes::eddsa_prehashed_t>) &&
     std::is_same_v<Key, curves::ed25519::public_key>) ||
    (std::is_same_v<Scheme, signing_schemes::ecdsa_sha256_t> && is_p256_public_key_v<Key>);

/**
 * Stops the build: no `async_verify` checks a signature of `Scheme` against this public key; the
 * message names the keys and schemes the asynchronous family has. Both catch-alls of
 * `async_verify`, with a policy and of the arity before the policies, give it.
 *
 * @tparam Scheme The scheme tag given, which makes the refusal dependent.
 */
template <class Scheme>
constexpr void refuse_async_verify_key() noexcept {
    static_assert(
        refused_v<Scheme>,
        "webcpp::crypto: async_verify takes crypto::signing_schemes::eddsa or "
        "crypto::signing_schemes::eddsa_prehashed with a curves::ed25519::public_key or "
        "crypto::signing_schemes::ecdsa_sha256 with a curves::p256::basic_public_key, the "
        "algorithms WebCrypto has: call crypto::verify for the others.");
}

/**
 * Stops the build with the one reason the key pair `Keypair` does not sign `Input` with `Scheme`:
 * the scheme is not the key pair's, or the input is not one of the scheme's on the key pair's
 * backend (`check_input`'s reasons).
 *
 * @tparam Keypair An Ed25519 or a P-256 key pair's type.
 * @tparam Scheme Any type, a scheme tag or not.
 * @tparam Input The input's type, without its reference and qualifiers.
 */
template <class Keypair, class Scheme, class Input>
constexpr void refuse_async_sign() noexcept {
    if constexpr (!signs_with_v<Keypair, Scheme>) {
        static_assert(
            refused_v<Scheme>,
            "webcpp::crypto: async_sign: this key pair does not sign with this scheme: an "
            "Ed25519 key pair signs with crypto::signing_schemes::eddsa or "
            "crypto::signing_schemes::eddsa_prehashed, a P-256 key pair with "
            "crypto::signing_schemes::ecdsa_sha256.");
    } else {
        check_input<Scheme, Input, typename key_backend<Keypair>::type>();
    }
}

/**
 * Stops the build with the one reason `async_sign` does not take `Keypair`: an X25519 key pair,
 * which agrees and does not sign, or a key pair of an algorithm WebCrypto lacks (secp256k1), or
 * anything that is not a key pair.
 *
 * @tparam Keypair Any type but an Ed25519 or a P-256 key pair.
 */
template <class Keypair>
constexpr void refuse_async_sign_keypair() noexcept {
    if constexpr (family_refuses_backend_v<Keypair>) {
        refuse_through_family<Keypair>();
    } else if constexpr (agreement_keypair<Keypair> && !signing_keypair<Keypair>) {
        static_assert(refused_v<Keypair>,
                      "webcpp::crypto: async_sign: X25519 key pairs agree; they do not sign: sign "
                      "with an Ed25519 key pair, which to_x25519() converts for agreement.");
    } else {
        static_assert(refused_v<Keypair>,
                      "webcpp::crypto: async_sign takes a key pair of an algorithm WebCrypto has "
                      "(Ed25519, P-256): call the key pair's synchronous signing function for the "
                      "others.");
    }
}

/**
 * Whether `Keypair` agrees with a peer of the type `PublicKey`, as `async_agree` takes them: an
 * agreement key pair and a peer of its own `public_key_type`, exactly, so that the operation keeps
 * the caller's peer and never a temporary converted from it.
 *
 * @tparam Keypair A key pair's type, or any type.
 * @tparam PublicKey The peer's type.
 */
template <class Keypair, class PublicKey>
concept agrees_with_peer =
    agreement_keypair<Keypair> && std::same_as<PublicKey, typename Keypair::public_key_type>;

/**
 * Stops the build: `async_agree` was given an agreement key pair of an algorithm WebCrypto lacks
 * (secp256k1), whose own synchronous `agree` the program calls instead.
 *
 * @tparam Keypair An agreement key pair's type other than X25519's and P-256's.
 */
template <class Keypair>
constexpr void refuse_async_agree_keypair() noexcept {
    if constexpr (family_refuses_backend_v<Keypair>) {
        refuse_through_family<Keypair>();
    } else {
        static_assert(refused_v<Keypair>,
                      "webcpp::crypto: async_agree takes a key pair of an algorithm WebCrypto has "
                      "(X25519, P-256): call the key pair's synchronous agree for the others.");
    }
}

/**
 * Whether `Keypair` is an Ed25519 key pair asked to sign under `eddsa_prehashed` on a backend that
 * completes by itself: what every Ed25519ph function refuses first, WebCrypto having no Ed25519ph.
 *
 * @tparam Keypair Any type.
 * @tparam Scheme Any type.
 */
template <class Keypair, class Scheme>
inline constexpr bool ed25519ph_on_browser_v =
    is_ed25519_keypair_v<Keypair> && std::is_same_v<Scheme, signing_schemes::eddsa_prehashed_t> &&
    asynchronous_backend_v<typename key_backend<Keypair>::type>;

/**
 * A valid input as the operation keeps it until it runs: a message as the view of its bytes, a
 * marker as itself, a view too. Neither copies the bytes, which are the caller's until the
 * completion; a temporary that holds the view, such as `prehashed{digest}` made in the call's
 * argument list, does not have to outlive the call, which a `deferred` operation launches later.
 *
 * @tparam Input A message's type or `prehashed<N>`.
 * @param signing_input The message or the marker.
 * @return The view the operation keeps.
 */
template <class Input>
[[nodiscard]] constexpr auto kept_input(Input const& signing_input) noexcept {
    if constexpr (is_prehashed_v<Input>) {
        return signing_input;
    } else {
        return message_bytes(signing_input);
    }
}

/**
 * The initiation of `async_from_secret` once its guard is held, for the free function and the
 * member: the engine of a backend that completes by itself, or `Keypair::from_secret` run when the
 * operation is initiated.
 *
 * @tparam Keypair A key pair of an algorithm WebCrypto has.
 * @param completion_executor The executor the completion is posted to.
 * @param secret_bytes The key pair's secret bytes.
 * @param completion_token The completion token.
 * @return What the completion token's `async_result` gives.
 */
template <class Keypair, class Executor, class CompletionToken>
auto initiate_from_secret(Executor const& completion_executor,
                          std::span<std::uint8_t const> secret_bytes,
                          CompletionToken&& completion_token) {
    using backend = Keypair::backend_type;
    if constexpr (asynchronous_backend_v<backend>) {
        // The trait first, then the capability (design D6's amendment, D9).
        constexpr bool imports =
            detail::backend::async_import_secret<async_engine<backend>, Keypair, Executor,
                                                 CompletionToken>;
        static_assert(imports_secret_keys_v<backend>,
                      "webcpp::crypto: this backend keeps its keys: no secret key enters it "
                      "(crypto::imports_secret_keys_v is false), so async_from_secret is not "
                      "available on it; make a key with async_generate.");
        static_assert(!imports_secret_keys_v<backend> || imports,
                      "webcpp::crypto: this backend completes by itself, and its engine has no "
                      "async_import_secret: async_from_secret is not available on it.");
        if constexpr (imports_secret_keys_v<backend> && imports) {
            return async_engine<backend>::template from_secret<Keypair>(
                completion_executor, secret_bytes, std::forward<CompletionToken>(completion_token));
        } else {
            // Never compiled into a program: an assertion above stopped the build.
            return complete_by_post(completion_executor, completion_token, []() noexcept {
                return boost::system::result<Keypair>(error::backend_failure);
            });
        }
    } else {
        return complete_by_post(completion_executor, completion_token, [secret_bytes]() noexcept {
            return Keypair::from_secret(secret_bytes);
        });
    }
}

/**
 * The initiation of `async_from_key` once its guard is held, for the free function and the
 * member: the engine of a backend that completes by itself, or `Cipher::from_key` run when the
 * operation is initiated.
 *
 * @tparam Cipher AES-GCM.
 * @param completion_executor The executor the completion is posted to.
 * @param key_bytes The key's bytes.
 * @param completion_token The completion token.
 * @return What the completion token's `async_result` gives.
 */
template <class Cipher, class Executor, class CompletionToken>
auto initiate_from_key(Executor const& completion_executor, std::span<std::uint8_t const> key_bytes,
                       CompletionToken&& completion_token) {
    using backend = Cipher::backend_type;
    if constexpr (asynchronous_backend_v<backend>) {
        constexpr bool imports = detail::backend::async_import_key<async_engine<backend>, Cipher,
                                                                   Executor, CompletionToken>;
        static_assert(imports,
                      "webcpp::crypto: this backend completes by itself, and its engine has no "
                      "async_import_key: async_from_key is not available on it.");
        if constexpr (imports) {
            return async_engine<backend>::template from_key<Cipher>(
                completion_executor, key_bytes, std::forward<CompletionToken>(completion_token));
        } else {
            // Never compiled into a program: the assertion above stopped the build.
            return refused_by_engine<boost::system::result<Cipher>>(completion_executor,
                                                                    completion_token);
        }
    } else {
        return complete_by_post(completion_executor, completion_token,
                                [key_bytes]() noexcept { return Cipher::from_key(key_bytes); });
    }
}

/**
 * The initiation of `async_generate` once its guard is held, for the free function and the
 * member: the engine of a backend that completes by itself, or `Keypair::generate` run when the
 * operation is initiated.
 *
 * @tparam Keypair A key pair of an algorithm WebCrypto has.
 * @param completion_executor The executor the completion is posted to.
 * @param completion_token The completion token.
 * @return What the completion token's `async_result` gives.
 */
template <class Keypair, class Executor, class CompletionToken>
auto initiate_generate(Executor const& completion_executor, CompletionToken&& completion_token) {
    using backend = Keypair::backend_type;
    if constexpr (asynchronous_backend_v<backend>) {
        constexpr bool generates = detail::backend::async_generate<async_engine<backend>, Keypair,
                                                                   Executor, CompletionToken>;
        static_assert(generates,
                      "webcpp::crypto: this backend completes by itself, and its engine has no "
                      "async_generate: async_generate is not available on it.");
        if constexpr (generates) {
            return async_engine<backend>::template generate<Keypair>(
                completion_executor, std::forward<CompletionToken>(completion_token));
        } else {
            // Never compiled into a program: the assertion above stopped the build.
            return refused_by_engine<boost::system::result<Keypair>>(completion_executor,
                                                                     completion_token);
        }
    } else {
        return complete_by_post(completion_executor, completion_token,
                                []() noexcept { return Keypair::generate(); });
    }
}

/**
 * The initiation of `async_sign` once its guard is held, for the free function and the member:
 * the key pair, the scheme and the input checked as `crypto::can_sign` checks the scheme and the
 * input (a digest on a synchronous backend without the curve's digest form is refused by
 * `key_pair.sign`, by its own message), then the engine of a backend that completes by itself, or
 * `key_pair.sign` run when the operation is initiated.
 *
 * @tparam Keypair An Ed25519 or a P-256 key pair.
 * @param completion_executor The executor the completion is posted to.
 * @param key_pair The key pair, the caller's until the completion.
 * @param signing_scheme The scheme.
 * @param signing_input The message or the marker.
 * @param completion_token The completion token.
 * @return What the completion token's `async_result` gives.
 */
template <class Keypair, class Executor, class Scheme, class Input, class CompletionToken>
auto initiate_sign(Executor const& completion_executor, Keypair const& key_pair,
                   Scheme signing_scheme, Input const& signing_input,
                   CompletionToken&& completion_token) {
    // The scheme and the input as `can_sign` checks them; a digest on a backend without the
    // curve's digest form is the synchronous `sign`'s to refuse, by its own message.
    if constexpr (!signs_with_v<Keypair, Scheme> ||
                  !input_valid_v<Scheme, Input, typename key_backend<Keypair>::type>) {
        refuse_async_sign<Keypair, Scheme, Input>();
    } else {
        using backend = Keypair::backend_type;
        if constexpr (asynchronous_backend_v<backend>) {
            constexpr bool signs = detail::backend::async_sign<async_engine<backend>, Keypair,
                                                               Scheme, Executor, CompletionToken>;
            static_assert(signs,
                          "webcpp::crypto: this backend completes by itself, and its engine has no "
                          "async_sign: async_sign is not available on it.");
            if constexpr (signs) {
                return async_engine<backend>::sign(completion_executor, key_pair, signing_scheme,
                                                   kept_input(signing_input),
                                                   std::forward<CompletionToken>(completion_token));
            } else {
                // Never compiled into a program: the assertion above stopped the build.
                return refused_by_engine<boost::system::result<signature_of_t<Keypair, Scheme>>>(
                    completion_executor, completion_token);
            }
        } else {
            return complete_by_post(
                completion_executor, completion_token,
                [&key_pair, signing_scheme, kept = kept_input(signing_input)]() noexcept {
                    return key_pair.sign(signing_scheme, kept);
                });
        }
    }
}

/**
 * Ed25519's `async_verify` once its guard is held, for the free functions and the members, under
 * `eddsa` and `eddsa_prehashed`: the scheme, the policy, the signature and the input checked as
 * `crypto::can_verify` checks the scheme, the policy, the signature and the input, then the engine
 * of a backend that completes by itself
 * (`eddsa` alone: the public functions refuse `eddsa_prehashed` there first), or the key's
 * `verify` run when the operation is initiated.
 *
 * @tparam Backend The backend.
 * @tparam Scheme `eddsa_t` or `eddsa_prehashed_t`; another scheme stops the build.
 * @tparam Policy `verification_policies::canonical_t`; another type stops the build.
 * @tparam Signature `curves::ed25519::signature`; another type stops the build.
 * @param completion_executor The executor the completion is posted to.
 * @param signature_value The signature, copied into the operation.
 * @param signing_input The message, or under `eddsa_prehashed` the marker of its SHA-512.
 * @param public_key The public key, copied into the operation.
 * @param completion_token The completion token.
 * @return What the completion token's `async_result` gives.
 */
template <class Backend, class Scheme, class Policy, class Executor, class Signature, class Input,
          class CompletionToken>
auto initiate_verify_ed25519(Executor const& completion_executor, Signature const& signature_value,
                             Input const& signing_input,
                             curves::ed25519::public_key const& public_key,
                             CompletionToken&& completion_token) {
    if constexpr (!std::is_same_v<Scheme, signing_schemes::eddsa_t> &&
                  !std::is_same_v<Scheme, signing_schemes::eddsa_prehashed_t>) {
        static_assert(
            refused_v<Scheme>,
            "webcpp::crypto: an Ed25519 public key verifies crypto::signing_schemes::eddsa or "
            "crypto::signing_schemes::eddsa_prehashed.");
    } else if constexpr (!check_policy<Policy, Scheme, curves::ed25519::public_key>() ||
                         !check_signature<curves::ed25519::signature, Signature, Scheme>()) {
        // Never compiled into a program: check_policy or check_signature stopped the build.
    } else if constexpr (!input_valid_v<Scheme, Input, Backend>) {
        check_input<Scheme, Input, Backend>();
    } else if constexpr (asynchronous_backend_v<Backend>) {
        constexpr bool verifies = detail::backend::async_verify<
            async_engine<Backend>, signing_schemes::eddsa_t, verification_policies::canonical_t,
            curves::ed25519::signature, curves::ed25519::public_key, Executor, CompletionToken>;
        static_assert(verifies,
                      "webcpp::crypto: this backend completes by itself, and its engine has no "
                      "async_verify: async_verify is not available on it.");
        if constexpr (verifies) {
            return async_engine<Backend>::verify(completion_executor, signing_schemes::eddsa,
                                                 verification_policies::canonical, signature_value,
                                                 kept_input(signing_input), public_key,
                                                 std::forward<CompletionToken>(completion_token));
        } else {
            // Never compiled into a program: the assertion above stopped the build.
            return refused_by_engine<boost::system::result<void>>(completion_executor,
                                                                  completion_token);
        }
    } else {
        return complete_by_post(
            completion_executor, completion_token,
            [signature_value, kept = kept_input(signing_input), public_key]() noexcept {
                return public_key.template verify<Backend>(
                    Scheme{}, verification_policies::canonical, signature_value, kept);
            });
    }
}

}  // namespace detail

/**
 * Makes an Ed25519, an X25519 or a P-256 key pair from its secret bytes, asynchronously:
 * `Keypair::from_secret(secret_bytes)` run when the operation is initiated, its result posted to
 * `completion_executor`.
 *
 * The free form of
 * `Keypair::async_from_secret(completion_executor, secret_bytes, completion_token)`, which it
 * calls.
 *
 * The secret is read before the call returns on every backend: the browser's writes it into
 * secure memory the operation owns at the call, so that a deferred operation launched after the
 * buffer changed imports the secret it was given.
 *
 * @tparam Keypair A `curves::ed25519::basic_keypair<Backend>`, a
 * `curves::x25519::basic_keypair<Backend>` or a `curves::p256::basic_keypair<Backend>`, on any
 * backend that has it; the other key pairs crypto has are not in WebCrypto: call their
 * `from_secret`.
 * @tparam Executor The executor's type, an Asio executor (an `io_context`'s or a strand's).
 * @tparam CompletionToken Any completion token for the signature `completion_token` states.
 * @param completion_executor The executor the completion is posted to.
 * @param secret_bytes The seed's `seed_size` bytes for an Ed25519 key pair, the secret key's
 * 32 bytes for an X25519 key pair, the secret scalar's `secret_key_size` (32 bytes, big-endian)
 * for a P-256 key pair.
 * @param completion_token The completion token, of signature
 * `void(boost::system::error_code, Keypair)`; on an error the key pair is empty, and every member
 * refuses with `invalid_state` (`invalid_key_size`, `invalid_secret_key` for a P-256 scalar 0 or
 * not below the group order, `backend_failure`).
 * @return What the completion token's `async_result` gives.
 */
template <class Keypair, class Executor, class CompletionToken>
auto async_from_secret(Executor const& completion_executor,
                       std::span<std::uint8_t const> secret_bytes,
                       CompletionToken&& completion_token) {
    secure::timing_guard const timing_scope;
    if constexpr (detail::family_refuses_backend_v<Keypair>) {
        detail::refuse_through_family<Keypair>();
    } else if constexpr (!detail::is_webcrypto_keypair_v<Keypair>) {
        static_assert(detail::refused_v<Keypair>,
                      "webcpp::crypto: async_from_secret takes a key pair of an algorithm "
                      "WebCrypto has (Ed25519, X25519, P-256): call the synchronous from_secret "
                      "for the others.");
    } else {
        return Keypair::async_from_secret(completion_executor, secret_bytes,
                                          std::forward<CompletionToken>(completion_token));
    }
}

/**
 * Makes an AEAD, a stream cipher or a secret box from its key bytes, asynchronously:
 * `Cipher::from_key(key_bytes)` run when the operation is initiated, its result posted to
 * `completion_executor`.
 *
 * The free form of `Cipher::async_from_key(completion_executor, key_bytes, completion_token)`,
 * which it calls where the type has it.
 *
 * The key is read before the call returns on a synchronous backend, at the initiation on the
 * browser's: the call itself, or a deferred operation's launch, the key the caller's until then. On
 * a backend that completes by itself only AES-GCM is offered: any other type stops the build
 * (design D6).
 *
 * @tparam Cipher A `secret_key_encryption::aead::cipher` (`ciphers::gcm<BlockCipher>`,
 * ChaCha20-Poly1305 and its forms) or a `secret_key_encryption::basic_secretbox`, with the member
 * `async_from_key`, or a `unauthenticated_encryption::stream_cipher` (`ciphers::basic_chacha20`),
 * on any backend that has it. A stream cipher without the member has its synchronous `from_key`
 * run when the operation is initiated, its result posted to `completion_executor`: its error
 * completion needs an empty cipher, made by a `noexcept` default constructor, public or private
 * with `detail::async_access` a friend; without one, as for an AEAD or a secret box without the
 * member, the build stops. A crypto_box is made by `from_keys`, synchronously.
 * @tparam Executor The executor's type, an Asio executor (an `io_context`'s or a strand's).
 * @tparam CompletionToken Any completion token for the signature `completion_token` states.
 * @param completion_executor The executor the completion is posted to.
 * @param key_bytes `Cipher::key_size` bytes.
 * @param completion_token The completion token, of signature
 * `void(boost::system::error_code, Cipher)`; on an error the object is empty, and every member
 * refuses with `invalid_state` (`invalid_key_size`, `errc::not_enough_memory`, `backend_failure`).
 * @return What the completion token's `async_result` gives.
 */
template <class Cipher, class Executor, class CompletionToken>
auto async_from_key(Executor const& completion_executor, std::span<std::uint8_t const> key_bytes,
                    CompletionToken&& completion_token) {
    secure::timing_guard const timing_scope;
    if constexpr (!secret_key_encryption::aead::cipher<Cipher> && !detail::is_secretbox_v<Cipher> &&
                  !unauthenticated_encryption::stream_cipher<Cipher>) {
        static_assert(detail::refused_v<Cipher>,
                      "webcpp::crypto: async_from_key takes an AEAD (a "
                      "secret_key_encryption::aead::cipher), a stream cipher (a "
                      "unauthenticated_encryption::stream_cipher) or a secret box: a crypto_box is "
                      "made by from_keys.");
    } else if constexpr (detail::refuses_async_stream_cipher_v<Cipher>) {
        detail::refuse_on_asynchronous_backend<
            typename std::remove_cvref_t<Cipher>::family_type,
            typename std::remove_cvref_t<Cipher>::backend_type>();
    } else if constexpr ((secret_key_encryption::aead::cipher<Cipher> ||
                          detail::is_secretbox_v<Cipher>) &&
                         detail::refuses_async_aead_v<Cipher>) {
        detail::refuse_on_asynchronous_backend<
            typename std::remove_cvref_t<Cipher>::family_type,
            typename std::remove_cvref_t<Cipher>::backend_type>();
    } else if constexpr (requires {
                             Cipher::async_from_key(
                                 completion_executor, key_bytes,
                                 std::forward<CompletionToken>(completion_token));
                         }) {
        return Cipher::async_from_key(completion_executor, key_bytes,
                                      std::forward<CompletionToken>(completion_token));
    } else if constexpr (!unauthenticated_encryption::stream_cipher<Cipher>) {
        static_assert(detail::refused_v<Cipher>,
                      "webcpp::crypto: async_from_key runs the synchronous from_key of a stream "
                      "cipher alone: an AEAD or a secret box without the member async_from_key "
                      "cannot be made asynchronously.");
    } else if constexpr (!detail::async_access::makes_empty_v<Cipher>) {
        static_assert(
            detail::refused_v<Cipher>,
            "webcpp::crypto: async_from_key posts a stream cipher's synchronous from_key, whose "
            "error completion gives an empty cipher: give the type a noexcept default "
            "constructor, public or private with webcpp::crypto::detail::async_access a friend.");
    } else {
        // A stream cipher without the member: its synchronous from_key, posted.
        return detail::complete_by_post(
            completion_executor, completion_token,
            [key_bytes]() noexcept { return Cipher::from_key(key_bytes); });
    }
}

/**
 * Makes an Ed25519, an X25519 or a P-256 key pair from a fresh secret, asynchronously:
 * `Keypair::generate()` run when the operation is initiated (the system's generator is drawn from
 * then), its result posted to `completion_executor`.
 *
 * The free form of `Keypair::async_generate(completion_executor, completion_token)`, which it
 * calls.
 *
 * @tparam Keypair A `curves::ed25519::basic_keypair<Backend>`, by default the family's
 * `curves::ed25519::keypair`, a `curves::x25519::basic_keypair<Backend>` or a
 * `curves::p256::basic_keypair<Backend>`; the other key pairs are not in WebCrypto: call their
 * `generate`.
 * @tparam Executor The executor's type, an Asio executor (an `io_context`'s or a strand's).
 * @tparam CompletionToken Any completion token for the signature `completion_token` states.
 * @param completion_executor The executor the completion is posted to.
 * @param completion_token The completion token, of signature
 * `void(boost::system::error_code, Keypair)`; on an error the key pair is empty, and every member
 * refuses with `invalid_state` (`entropy_unavailable`, `backend_failure`).
 * @return What the completion token's `async_result` gives.
 */
template <class Keypair = curves::ed25519::keypair, class Executor, class CompletionToken>
auto async_generate(Executor const& completion_executor, CompletionToken&& completion_token) {
    secure::timing_guard const timing_scope;
    if constexpr (detail::family_refuses_backend_v<Keypair>) {
        detail::refuse_through_family<Keypair>();
    } else if constexpr (!detail::is_webcrypto_keypair_v<Keypair>) {
        static_assert(detail::refused_v<Keypair>,
                      "webcpp::crypto: async_generate takes a key pair of an algorithm WebCrypto "
                      "has (Ed25519, X25519, P-256): call the synchronous generate for the "
                      "others.");
    } else {
        return Keypair::async_generate(completion_executor,
                                       std::forward<CompletionToken>(completion_token));
    }
}

namespace secret_key_encryption::aead {

/**
 * Seals a message in place, asynchronously: `aead_cipher.seal` run when the operation is
 * initiated, its result posted to `completion_executor`.
 *
 * The free form of the member `aead_cipher.async_seal`, which it calls with the arguments after
 * `aead_cipher`.
 *
 * `aead_cipher` and the spans are the caller's until the completion: a synchronous backend reads
 * and writes them before the call returns, the browser's later. `data_bytes` holds the ciphertext
 * at the completion. A refusal before the backend (`invalid_nonce_size`, `message_too_long`,
 * `invalid_state`, the browser's `key_on_another_thread`) leaves it untouched, also where the
 * runtime has no WebCrypto; a backend's failure zeroes it, as `seal` does. On a backend that
 * completes by itself only AES-GCM is offered: any other AEAD stops the build (design D6).
 *
 * @tparam Cipher A `cipher`: AES-GCM, ChaCha20-Poly1305 or one of its forms.
 * @tparam Executor The executor's type, an Asio executor (an `io_context`'s or a strand's).
 * @tparam CompletionToken Any completion token for the signature `completion_token` states.
 * @param completion_executor The executor the completion is posted to.
 * @param aead_cipher The keyed object.
 * @param nonce_bytes The nonce, of a size the AEAD accepts, never reused under this key.
 * @param associated_data_bytes Authenticated, not encrypted.
 * @param data_bytes The message.
 * @param completion_token The completion token, of signature
 * `void(boost::system::error_code, Cipher::result_type)`: the tag; on an error the zeroed tag.
 * @return What the completion token's `async_result` gives.
 */
template <class Executor, cipher Cipher, class CompletionToken>
auto async_seal(Executor const& completion_executor, Cipher& aead_cipher,
                std::span<std::uint8_t const> nonce_bytes,
                std::span<std::uint8_t const> associated_data_bytes,
                std::span<std::uint8_t> data_bytes, CompletionToken&& completion_token) {
    secure::timing_guard const timing_scope;
    if constexpr (detail::refuses_async_aead_v<Cipher>) {
        detail::refuse_on_asynchronous_backend<
            typename std::remove_cvref_t<Cipher>::family_type,
            typename std::remove_cvref_t<Cipher>::backend_type>();
    } else {
        return aead_cipher.async_seal(completion_executor, nonce_bytes, associated_data_bytes,
                                      data_bytes, std::forward<CompletionToken>(completion_token));
    }
}

/**
 * Opens a message in place, asynchronously: `aead_cipher.open` run when the operation is
 * initiated, its result posted to `completion_executor`.
 *
 * The free form of the member `aead_cipher.async_open`, which it calls with the arguments after
 * `aead_cipher`.
 *
 * `aead_cipher` and the spans are the caller's until the completion. `data_bytes` holds the
 * plaintext at a successful completion; a wrong tag (`authentication_failed`) or a backend's
 * failure zeroes it, a guard's refusal leaves it untouched, as `open` does. On a backend that
 * completes by itself only AES-GCM is offered: any other AEAD stops the build (design D6).
 *
 * @tparam Cipher A `cipher`: AES-GCM, ChaCha20-Poly1305 or one of its forms.
 * @tparam Executor The executor's type, an Asio executor (an `io_context`'s or a strand's).
 * @tparam CompletionToken Any completion token for the signature `completion_token` states.
 * @param completion_executor The executor the completion is posted to.
 * @param aead_cipher The keyed object.
 * @param nonce_bytes The nonce of the seal.
 * @param associated_data_bytes The associated data of the seal.
 * @param data_bytes The ciphertext.
 * @param tag_bytes The seal's tag, 16 bytes.
 * @param completion_token The completion token, of signature `void(boost::system::error_code)`.
 * @return What the completion token's `async_result` gives.
 */
template <class Executor, cipher Cipher, class CompletionToken>
auto async_open(Executor const& completion_executor, Cipher& aead_cipher,
                std::span<std::uint8_t const> nonce_bytes,
                std::span<std::uint8_t const> associated_data_bytes,
                std::span<std::uint8_t> data_bytes, std::span<std::uint8_t const> tag_bytes,
                CompletionToken&& completion_token) {
    secure::timing_guard const timing_scope;
    if constexpr (detail::refuses_async_aead_v<Cipher>) {
        detail::refuse_on_asynchronous_backend<
            typename std::remove_cvref_t<Cipher>::family_type,
            typename std::remove_cvref_t<Cipher>::backend_type>();
    } else {
        return aead_cipher.async_open(completion_executor, nonce_bytes, associated_data_bytes,
                                      data_bytes, tag_bytes,
                                      std::forward<CompletionToken>(completion_token));
    }
}

/**
 * A box given to the AEAD form of `async_seal`, which takes associated data: refused, naming the
 * box form.
 *
 * Never called: the refusal stops the build where it is instantiated.
 *
 * @tparam Executor The executor's type.
 * @tparam Box An `authenticated_box`, which is no `cipher`.
 * @tparam CompletionToken The completion token's type.
 * @return Never returns to a program: it does not compile.
 */
template <class Executor, authenticated_box Box, class CompletionToken>
void async_seal(Executor const& /*completion_executor*/, Box& /*keyed_box*/,
                std::span<std::uint8_t const> /*nonce_bytes*/,
                std::span<std::uint8_t const> /*associated_data_bytes*/,
                std::span<std::uint8_t> /*data_bytes*/, CompletionToken&& /*completion_token*/) {
    static_assert(detail::dependent_false<Box>,
                  "webcpp::crypto: async_seal: a secret box or a crypto_box takes no associated "
                  "data: secret_key_encryption::async_seal(executor, box, nonce, data, token).");
}

/**
 * A box given to the AEAD form of `async_open`, which takes associated data: refused, naming the
 * box form.
 *
 * Never called: the refusal stops the build where it is instantiated.
 *
 * @tparam Executor The executor's type.
 * @tparam Box An `authenticated_box`, which is no `cipher`.
 * @tparam CompletionToken The completion token's type.
 * @return Never returns to a program: it does not compile.
 */
template <class Executor, authenticated_box Box, class CompletionToken>
void async_open(Executor const& /*completion_executor*/, Box& /*keyed_box*/,
                std::span<std::uint8_t const> /*nonce_bytes*/,
                std::span<std::uint8_t const> /*associated_data_bytes*/,
                std::span<std::uint8_t> /*data_bytes*/, std::span<std::uint8_t const> /*tag_bytes*/,
                CompletionToken&& /*completion_token*/) {
    static_assert(detail::dependent_false<Box>,
                  "webcpp::crypto: async_open: a secret box or a crypto_box takes no associated "
                  "data: secret_key_encryption::async_open(executor, box, nonce, data, tag, "
                  "token).");
}

}  // namespace secret_key_encryption::aead

namespace secret_key_encryption {

/**
 * Seals a message in place with a box, asynchronously: `keyed_box.seal` run when the operation is
 * initiated, its result posted to `completion_executor`.
 *
 * The free form of the member `keyed_box.async_seal`, which it calls with the arguments after
 * `keyed_box`, for a secret box and a crypto_box alike (design R21).
 *
 * `keyed_box` and the spans are the caller's until the completion. `data_bytes` holds the
 * ciphertext at the completion; a guard's refusal leaves it untouched, a backend's failure zeroes
 * it, as `seal` does. WebCrypto has neither: on a backend that completes by itself the call stops
 * the build (design D6).
 *
 * @tparam Box An `authenticated_box`: a secret box or a crypto_box.
 * @tparam Executor The executor's type, an Asio executor (an `io_context`'s or a strand's).
 * @tparam CompletionToken Any completion token for the signature `completion_token` states.
 * @param completion_executor The executor the completion is posted to.
 * @param keyed_box The keyed box.
 * @param nonce_bytes The nonce, `Box::nonce_size` bytes, never reused under this key.
 * @param data_bytes The message.
 * @param completion_token The completion token, of signature
 * `void(boost::system::error_code, Box::result_type)`: the tag; on an error the zeroed tag.
 * @return What the completion token's `async_result` gives.
 */
template <class Executor, authenticated_box Box, class CompletionToken>
auto async_seal(Executor const& completion_executor, Box& keyed_box,
                std::span<std::uint8_t const> nonce_bytes, std::span<std::uint8_t> data_bytes,
                CompletionToken&& completion_token) {
    secure::timing_guard const timing_scope;
    if constexpr (detail::refuses_async_aead_v<Box>) {
        detail::refuse_on_asynchronous_backend<typename std::remove_cvref_t<Box>::family_type,
                                               typename std::remove_cvref_t<Box>::backend_type>();
    } else {
        return keyed_box.async_seal(completion_executor, nonce_bytes, data_bytes,
                                    std::forward<CompletionToken>(completion_token));
    }
}

/**
 * Opens a message in place with a box, asynchronously: `keyed_box.open` run when the operation is
 * initiated, its result posted to `completion_executor`.
 *
 * The free form of the member `keyed_box.async_open`, which it calls with the arguments after
 * `keyed_box`, for a secret box and a crypto_box alike (design R21).
 *
 * `keyed_box` and the spans are the caller's until the completion. `data_bytes` holds the
 * plaintext at a successful completion; a wrong tag (`authentication_failed`) or a backend's
 * failure zeroes it, a guard's refusal leaves it untouched, as `open` does. WebCrypto has neither:
 * on a backend that completes by itself the call stops the build (design D6).
 *
 * @tparam Box An `authenticated_box`: a secret box or a crypto_box.
 * @tparam Executor The executor's type, an Asio executor (an `io_context`'s or a strand's).
 * @tparam CompletionToken Any completion token for the signature `completion_token` states.
 * @param completion_executor The executor the completion is posted to.
 * @param keyed_box The keyed box.
 * @param nonce_bytes The nonce of the seal.
 * @param data_bytes The ciphertext.
 * @param tag_bytes The seal's tag, `Box::tag_size` bytes.
 * @param completion_token The completion token, of signature `void(boost::system::error_code)`.
 * @return What the completion token's `async_result` gives.
 */
template <class Executor, authenticated_box Box, class CompletionToken>
auto async_open(Executor const& completion_executor, Box& keyed_box,
                std::span<std::uint8_t const> nonce_bytes, std::span<std::uint8_t> data_bytes,
                std::span<std::uint8_t const> tag_bytes, CompletionToken&& completion_token) {
    secure::timing_guard const timing_scope;
    if constexpr (detail::refuses_async_aead_v<Box>) {
        detail::refuse_on_asynchronous_backend<typename std::remove_cvref_t<Box>::family_type,
                                               typename std::remove_cvref_t<Box>::backend_type>();
    } else {
        return keyed_box.async_open(completion_executor, nonce_bytes, data_bytes, tag_bytes,
                                    std::forward<CompletionToken>(completion_token));
    }
}

}  // namespace secret_key_encryption

namespace unauthenticated_encryption {

/**
 * XORs a stream cipher's keystream into `data_bytes`, in place, asynchronously:
 * `keyed_cipher.apply_keystream` run when the operation is initiated, its result posted to
 * `completion_executor`.
 *
 * The free form of the member `keyed_cipher.async_apply_keystream`, which it calls with the
 * arguments after `keyed_cipher` where the type has it. It names no backend and reads only the
 * algorithm's `counter_type` (owner decision 7), so that a stream cipher of another shape runs
 * through it; on a backend that completes by itself, ChaCha20's member stops the build (design D6).
 *
 * `keyed_cipher` and the spans are the caller's until the completion: a synchronous backend reads
 * and writes them before the call returns. A guard's refusal (`invalid_state`,
 * `invalid_nonce_size`, `counter_overflow`) leaves `data_bytes` untouched; a backend's failure
 * zeroes it, as `apply_keystream` does.
 *
 * @tparam Executor The executor's type, an Asio executor (an `io_context`'s or a strand's).
 * @tparam Cipher A `stream_cipher`, which the signature requires; one without the member
 * `async_apply_keystream` has its synchronous `apply_keystream` run when the operation is
 * initiated, its result posted to `completion_executor`. The completion carries no value, so the
 * fallback needs nothing beyond the concept.
 * @tparam CompletionToken Any completion token for the signature `completion_token` states.
 * @param completion_executor The executor the completion is posted to.
 * @param keyed_cipher The keyed object.
 * @param nonce_bytes The nonce, `Cipher::nonce_size` bytes, never repeated under this key.
 * @param data_bytes The data, the plaintext or the ciphertext.
 * @param initial_counter The block counter of the first block.
 * @param completion_token The completion token, of signature `void(boost::system::error_code)`.
 * @return What the completion token's `async_result` gives.
 */
template <class Executor, stream_cipher Cipher, class CompletionToken>
auto async_apply_keystream(Executor const& completion_executor, Cipher& keyed_cipher,
                           std::span<std::uint8_t const> nonce_bytes,
                           std::span<std::uint8_t> data_bytes,
                           typename Cipher::counter_type initial_counter,
                           CompletionToken&& completion_token) {
    secure::timing_guard const timing_scope;
    if constexpr (requires {
                      keyed_cipher.async_apply_keystream(
                          completion_executor, nonce_bytes, data_bytes, initial_counter,
                          std::forward<CompletionToken>(completion_token));
                  }) {
        return keyed_cipher.async_apply_keystream(completion_executor, nonce_bytes, data_bytes,
                                                  initial_counter,
                                                  std::forward<CompletionToken>(completion_token));
    } else {
        // A stream cipher without the member: its synchronous apply_keystream, posted.
        return detail::complete_by_post(
            completion_executor, completion_token,
            [&keyed_cipher, nonce_bytes, data_bytes, initial_counter]() noexcept {
                return keyed_cipher.apply_keystream(nonce_bytes, data_bytes, initial_counter);
            });
    }
}

}  // namespace unauthenticated_encryption

namespace single_use_key_authentication {

/**
 * Authenticates a message under a key used for it alone, asynchronously:
 * `Authenticator::authenticate(key_bytes, message_bytes)` run when the operation is initiated, its
 * result posted to `completion_executor`.
 *
 * The free form of the static `Authenticator::async_authenticate`, which it calls where the type
 * has it; a single-use key authenticator without it has its synchronous `authenticate` run and
 * posted. On a backend that completes by itself Poly1305's member stops the build (design D15):
 * WebCrypto has no Poly1305.
 *
 * The spans are the caller's until the completion: a synchronous backend reads them before the
 * call returns.
 *
 * @tparam Authenticator A `single_use_key_authenticator`: `authenticators::poly1305<Backend>`.
 * @tparam Executor The executor's type, an Asio executor (an `io_context`'s or a strand's).
 * @tparam CompletionToken Any completion token for the signature `completion_token` states.
 * @param completion_executor The executor the completion is posted to.
 * @param key_bytes The one-time key, the algorithm's `key_size` bytes, used for this message alone.
 * @param message_bytes The message, of any length, empty included.
 * @param completion_token The completion token, of signature
 * `void(boost::system::error_code, typename Authenticator::result_type)`; on an error the zeroed
 * tag (`invalid_key_size`, the backend's).
 * @return What the completion token's `async_result` gives.
 */
template <single_use_key_authenticator Authenticator, class Executor, class CompletionToken>
auto async_authenticate(Executor const& completion_executor,
                        std::span<std::uint8_t const> key_bytes,
                        std::span<std::uint8_t const> message_bytes,
                        CompletionToken&& completion_token) {
    secure::timing_guard const timing_scope;
    if constexpr (requires {
                      Authenticator::async_authenticate(
                          completion_executor, key_bytes, message_bytes,
                          std::forward<CompletionToken>(completion_token));
                  }) {
        return Authenticator::async_authenticate(completion_executor, key_bytes, message_bytes,
                                                 std::forward<CompletionToken>(completion_token));
    } else {
        // An authenticator without the member: its synchronous authenticate, posted.
        return detail::complete_by_post(
            completion_executor, completion_token, [key_bytes, message_bytes]() noexcept {
                return Authenticator::authenticate(key_bytes, message_bytes);
            });
    }
}

/**
 * Verifies a message's tag under a key used for it alone, asynchronously:
 * `Authenticator::verify(key_bytes, message_bytes, tag_bytes)` run when the operation is
 * initiated, its result posted to `completion_executor`.
 *
 * The free form of the static `Authenticator::async_verify`, which it calls where the type has
 * it; a single-use key authenticator without it has its synchronous `verify` run and posted. On a
 * backend that completes by itself Poly1305's member stops the build (design D15).
 *
 * The spans are the caller's until the completion: a synchronous backend reads them before the
 * call returns.
 *
 * @tparam Authenticator A `single_use_key_authenticator`: `authenticators::poly1305<Backend>`.
 * @tparam Executor The executor's type, an Asio executor (an `io_context`'s or a strand's).
 * @tparam CompletionToken Any completion token for the signature `completion_token` states.
 * @param completion_executor The executor the completion is posted to.
 * @param key_bytes The one-time key, the algorithm's `key_size` bytes, used for this message alone.
 * @param message_bytes The message, of any length, empty included.
 * @param tag_bytes The tag to check, the algorithm's `tag_size` bytes.
 * @param completion_token The completion token, of signature `void(boost::system::error_code)`
 * (`invalid_key_size`, `invalid_tag_size`, `authentication_failed`, the backend's).
 * @return What the completion token's `async_result` gives.
 */
template <single_use_key_authenticator Authenticator, class Executor, class CompletionToken>
auto async_verify(Executor const& completion_executor, std::span<std::uint8_t const> key_bytes,
                  std::span<std::uint8_t const> message_bytes,
                  std::span<std::uint8_t const> tag_bytes, CompletionToken&& completion_token) {
    secure::timing_guard const timing_scope;
    if constexpr (requires {
                      Authenticator::async_verify(completion_executor, key_bytes, message_bytes,
                                                  tag_bytes,
                                                  std::forward<CompletionToken>(completion_token));
                  }) {
        return Authenticator::async_verify(completion_executor, key_bytes, message_bytes, tag_bytes,
                                           std::forward<CompletionToken>(completion_token));
    } else {
        // An authenticator without the member: its synchronous verify, posted.
        return detail::complete_by_post(completion_executor, completion_token,
                                        [key_bytes, message_bytes, tag_bytes]() noexcept {
                                            return Authenticator::verify(key_bytes, message_bytes,
                                                                         tag_bytes);
                                        });
    }
}

/**
 * Refuses a type that is no single-use key authenticator, a `webcpp::hash` MAC or an AEAD among
 * them, with one message that says what it takes.
 *
 * @tparam Authenticator The type given.
 * @tparam Arguments The arguments' types.
 */
template <class Authenticator, class... Arguments>
    requires(!single_use_key_authenticator<Authenticator>)
void async_authenticate(Arguments&&... /*arguments*/) noexcept {
    static_assert(detail::dependent_false<Authenticator>,
                  "webcpp::crypto: single_use_key_authentication::async_authenticate takes a "
                  "single-use key authenticator (authenticators::poly1305); a reusable key's MAC "
                  "is webcpp::hash::async_hmac (HMAC).");
}

/**
 * Refuses a type that is no single-use key authenticator, a `webcpp::hash` MAC or an AEAD among
 * them, with one message that says what it takes.
 *
 * @tparam Authenticator The type given.
 * @tparam Arguments The arguments' types.
 */
template <class Authenticator, class... Arguments>
    requires(!single_use_key_authenticator<Authenticator>)
void async_verify(Arguments&&... /*arguments*/) noexcept {
    static_assert(detail::dependent_false<Authenticator>,
                  "webcpp::crypto: single_use_key_authentication::async_verify takes a single-use "
                  "key authenticator (authenticators::poly1305); a reusable key's MAC is "
                  "webcpp::hash::async_hmac (HMAC).");
}

}  // namespace single_use_key_authentication

/**
 * Signs with an Ed25519 or a P-256 key pair, asynchronously:
 * `key_pair.sign(signing_scheme, signing_input)` run when the operation is initiated, its result
 * posted to `completion_executor`.
 *
 * The free form of the member `key_pair.async_sign`, which it calls with the arguments after
 * `key_pair`.
 *
 * Ed25519 signs the message with `crypto::signing_schemes::eddsa`, or with
 * `crypto::signing_schemes::eddsa_prehashed` (Ed25519ph)
 * `crypto::signing_schemes::prehashed{digest}`, the message's 64-byte SHA-512, on a native backend
 * alone (WebCrypto has no Ed25519ph: the browser's backend stops the build first); P-256 signs with
 * `crypto::signing_schemes::ecdsa_sha256` the message, which it hashes with SHA-256, as WebCrypto's
 * ECDSA with SHA-256 signs, or `crypto::signing_schemes::prehashed{digest}` (RFC 6979's nonce: the
 * same key and input give the same signature; S low).
 *
 * The key pair, the scheme and the input are checked as `crypto::can_sign` checks the scheme and
 * the input, before anything else: another pair stops the build with its reason, and so does a
 * marker on a backend that completes by itself (WebCrypto has no prehash mode); a digest on a
 * synchronous backend without P-256's digest form is refused by the key pair's `sign`, by its own
 * message. `key_pair` and the bytes the input
 * views are the caller's until the completion.
 *
 * @tparam Keypair A `curves::ed25519::basic_keypair<Backend>` or a
 * `curves::p256::basic_keypair<Backend>`; the other key pairs are not in WebCrypto: call the key
 * pair's own `sign`.
 * @tparam Executor The executor's type, an Asio executor (an `io_context`'s or a strand's).
 * @tparam Scheme `crypto::signing_schemes::eddsa_t` or `crypto::signing_schemes::eddsa_prehashed_t`
 * for Ed25519, `crypto::signing_schemes::ecdsa_sha256_t` for P-256.
 * @tparam Input A message, bytes that convert to `std::span<std::uint8_t const>`, of any size,
 * empty included, or for P-256 `crypto::signing_schemes::prehashed<32>`; under
 * `crypto::signing_schemes::eddsa_prehashed`, `crypto::signing_schemes::prehashed<64>` alone.
 * @tparam CompletionToken Any completion token for the signature `completion_token` states.
 * @param completion_executor The executor the completion is posted to.
 * @param key_pair The key pair.
 * @param signing_scheme `crypto::signing_schemes::eddsa`,
 * `crypto::signing_schemes::eddsa_prehashed` or `crypto::signing_schemes::ecdsa_sha256`.
 * @param signing_input The message, or for P-256 `crypto::signing_schemes::prehashed{digest}`, its
 * 32-byte SHA-256 digest, or under `crypto::signing_schemes::eddsa_prehashed`
 * `crypto::signing_schemes::prehashed{digest}`, its 64-byte SHA-512 digest.
 * @param completion_token The completion token, of signature `void(error_code, signature)`, the
 * signature the key pair's type, `curves::ed25519::signature` or `curves::p256::ecdsa_signature`
 * (r then s, IEEE P1363's form, WebCrypto's); on an error the signature of zeros
 * (`invalid_state`, `backend_failure`).
 * @return What the completion token's `async_result` gives.
 */
template <class Keypair, class Executor, class Scheme, class Input, class CompletionToken>
    requires signing_keypair<Keypair>
auto async_sign(Executor const& completion_executor, Keypair const& key_pair, Scheme signing_scheme,
                Input const& signing_input, CompletionToken&& completion_token) {
    secure::timing_guard const timing_scope;
    if constexpr (detail::ed25519ph_on_browser_v<Keypair, Scheme>) {
        detail::refuse_ed25519ph_on_asynchronous_backend<
            typename detail::key_backend<Keypair>::type>();
    } else if constexpr (!detail::is_ed25519_keypair_v<Keypair> &&
                         !detail::is_p256_keypair_v<Keypair>) {
        detail::refuse_async_sign_keypair<Keypair>();
    } else {
        return key_pair.async_sign(completion_executor, signing_scheme, signing_input,
                                   std::forward<CompletionToken>(completion_token));
    }
}

/**
 * Stops the build: `async_sign` takes a signing key pair (`crypto::signing_keypair`), and the
 * second argument is not one: an X25519 key pair, which agrees and does not sign, or anything that
 * is not a key pair.
 *
 * @tparam Keypair The second argument's type.
 * @tparam Executor The executor's type.
 * @tparam Scheme The scheme's type.
 * @tparam Input The input's type.
 * @tparam CompletionToken The completion token's type.
 * @param completion_executor The executor.
 * @param key_pair The second argument.
 * @param signing_scheme The scheme.
 * @param signing_input The input.
 * @param completion_token The completion token.
 */
template <class Keypair, class Executor, class Scheme, class Input, class CompletionToken>
    requires(!signing_keypair<Keypair>)
void async_sign([[maybe_unused]] Executor const& completion_executor,
                [[maybe_unused]] Keypair const& key_pair, [[maybe_unused]] Scheme signing_scheme,
                [[maybe_unused]] Input const& signing_input,
                [[maybe_unused]] CompletionToken&& completion_token) {
    detail::refuse_async_sign_keypair<Keypair>();
}

/**
 * Verifies an Ed25519 signature (RFC 8032's pure Ed25519) under a verification policy,
 * asynchronously: `crypto::verify<Backend>(crypto::signing_schemes::eddsa,
 * crypto::verification_policies::canonical, ...)` run when the operation is initiated, its result
 * posted to `completion_executor`.
 *
 * The free form of the member `public_key.async_verify<Backend>`, which it calls with the
 * arguments other than `public_key`, the scheme `crypto::signing_schemes::eddsa` among them, and
 * which runs the key's `verify`, with the same work.
 *
 * The policy, the signature and the input are checked as `crypto::can_verify` checks the scheme,
 * the policy, the signature and the input, before anything else: another policy than `canonical`
 * stops the build, as does a signature of another type, bytes included, and a marker (Ed25519 signs
 * the message itself). The message's bytes are the caller's until the completion; the signature and
 * the public key are copied.
 *
 * @tparam Backend The backend; by default the asynchronous family's.
 * @tparam Executor The executor's type, an Asio executor (an `io_context`'s or a strand's).
 * @tparam Policy `crypto::verification_policies::canonical_t`; anything else stops the build.
 * @tparam Signature `curves::ed25519::signature`; another type stops the build.
 * @tparam Input A message, bytes that convert to `std::span<std::uint8_t const>`.
 * @tparam CompletionToken Any completion token for the signature `completion_token` states.
 * @param completion_executor The executor the completion is posted to.
 * @param signing_scheme `crypto::signing_schemes::eddsa`.
 * @param verification_policy `crypto::verification_policies::canonical` (libsodium's rules).
 * @param signature_value The signature; bytes from a peer are made into one by
 * `curves::ed25519::signature::from_bytes`.
 * @param message_bytes The signed bytes.
 * @param public_key The signer's public key.
 * @param completion_token The completion token, of signature `void(boost::system::error_code)`:
 * `invalid_signature` for a signature that does not verify; `backend_failure`.
 * @return What the completion token's `async_result` gives.
 */
template <class Backend = default_async_backend_t<families::ed25519>, class Executor, class Policy,
          class Signature, class Input, class CompletionToken>
auto async_verify(Executor const& completion_executor, signing_schemes::eddsa_t signing_scheme,
                  Policy verification_policy, Signature const& signature_value,
                  Input const& message_bytes, curves::ed25519::public_key const& public_key,
                  CompletionToken&& completion_token) {
    secure::timing_guard const timing_scope;
    return public_key.template async_verify<Backend>(
        completion_executor, signing_scheme, verification_policy, signature_value, message_bytes,
        std::forward<CompletionToken>(completion_token));
}

/**
 * Verifies an Ed25519ph signature (RFC 8032's Ed25519 over a message's SHA-512) under a
 * verification policy, asynchronously: `crypto::verify<Backend>` of
 * `crypto::signing_schemes::eddsa_prehashed` and `crypto::verification_policies::canonical` run
 * when the operation is initiated, its result posted to `completion_executor`.
 *
 * The free form of the member `public_key.async_verify<Backend>`, which it calls with the
 * arguments other than `public_key`, the scheme `crypto::signing_schemes::eddsa_prehashed` among
 * them, and which runs the key's `verify`, with the same work. It runs on a native backend: on one
 * that completes by itself it stops the build first (WebCrypto has no Ed25519ph).
 *
 * The policy, the signature and the input are checked as `crypto::can_verify` checks the scheme,
 * the policy, the signature and the input, before anything else: another policy than `canonical`
 * stops the build, as does a signature of another type, bytes included, a message and a digest of
 * another size. The digest's bytes are the caller's until the completion; the signature and the
 * public key are copied.
 *
 * @tparam Backend The backend; by default the asynchronous family's.
 * @tparam Executor The executor's type, an Asio executor (an `io_context`'s or a strand's).
 * @tparam Policy `crypto::verification_policies::canonical_t`; anything else stops the build.
 * @tparam Signature `curves::ed25519::signature`; another type stops the build.
 * @tparam Input `crypto::signing_schemes::prehashed<64>`, the message's SHA-512.
 * @tparam CompletionToken Any completion token for the signature `completion_token` states.
 * @param completion_executor The executor the completion is posted to.
 * @param signing_scheme `crypto::signing_schemes::eddsa_prehashed`.
 * @param verification_policy `crypto::verification_policies::canonical` (libsodium's rules).
 * @param signature_value The signature; bytes from a peer are made into one by
 * `curves::ed25519::signature::from_bytes`.
 * @param digest_input `crypto::signing_schemes::prehashed{digest}`, the 64 bytes of the message's
 * SHA-512.
 * @param public_key The signer's public key.
 * @param completion_token The completion token, of signature `void(boost::system::error_code)`:
 * `invalid_signature` for a signature that does not verify, an `eddsa` signature included;
 * `backend_failure`.
 * @return What the completion token's `async_result` gives.
 */
template <class Backend = default_async_backend_t<families::ed25519>, class Executor, class Policy,
          class Signature, class Input, class CompletionToken>
auto async_verify(Executor const& completion_executor,
                  signing_schemes::eddsa_prehashed_t signing_scheme, Policy verification_policy,
                  Signature const& signature_value, Input const& digest_input,
                  curves::ed25519::public_key const& public_key,
                  CompletionToken&& completion_token) {
    secure::timing_guard const timing_scope;
    if constexpr (detail::asynchronous_backend_v<Backend>) {
        detail::refuse_ed25519ph_on_asynchronous_backend<Backend>();
    } else {
        return public_key.template async_verify<Backend>(
            completion_executor, signing_scheme, verification_policy, signature_value, digest_input,
            std::forward<CompletionToken>(completion_token));
    }
}

/**
 * Verifies a P-256 ECDSA signature over SHA-256 under a verification policy, asynchronously:
 * `crypto::verify(crypto::signing_schemes::ecdsa_sha256, verification_policy, ...)` run when the
 * operation is initiated, its result posted to `completion_executor`; the message is hashed with
 * SHA-256, as WebCrypto's ECDSA with SHA-256 verifies, or
 * `crypto::signing_schemes::prehashed{digest}` gives its digest.
 *
 * The free form of the member `public_key.async_verify`, which it calls with the arguments
 * other than `public_key`, the scheme `crypto::signing_schemes::ecdsa_sha256` among them, and which
 * runs the key's `verify`, with the same work.
 *
 * Under `crypto::verification_policies::low_s_only` a high S is refused before any backend call;
 * under `any_s` a high S and a low S are both accepted, as WebCrypto accepts them. The policy, the
 * signature and the input are checked as `crypto::can_verify` checks the scheme, the policy, the
 * signature and the input, before anything else: another policy stops the build, as does a
 * signature of another type, bytes included, and a marker on a backend that completes by itself;
 * a digest on a synchronous backend without P-256's digest form is refused by the key's `verify`,
 * by its own message. The key and the bytes the input views are the
 * caller's until the completion; the signature is copied.
 *
 * @tparam Backend The key's backend, which verifies: deduced from the key, or named first, as on
 * every curve.
 * @tparam Executor The executor's type, an Asio executor (an `io_context`'s or a strand's).
 * @tparam Policy `crypto::verification_policies::low_s_only_t` or `any_s_t`; anything else stops
 * the build.
 * @tparam Signature `curves::p256::ecdsa_signature`; another type stops the build.
 * @tparam Input A message, bytes that convert to `std::span<std::uint8_t const>`, of any size,
 * empty included, or `crypto::signing_schemes::prehashed<32>`.
 * @tparam CompletionToken Any completion token for the signature `completion_token` states.
 * @param completion_executor The executor the completion is posted to.
 * @param signing_scheme `crypto::signing_schemes::ecdsa_sha256`.
 * @param verification_policy `crypto::verification_policies::low_s_only` or `any_s`.
 * @param signature_value The signature, r then s (IEEE P1363's form, WebCrypto's); bytes from a
 * peer are made into one by `curves::p256::ecdsa_signature::from_bytes`, and DER by
 * `codecs::decode<curves::p256::ecdsa_signature>(crypto::formats::der, bytes)`.
 * @param signing_input The signed message, or `crypto::signing_schemes::prehashed{digest}`, its
 * 32-byte SHA-256 digest.
 * @param public_key The signer's public key, validated when it was made.
 * @param completion_token The completion token, of signature `void(boost::system::error_code)`:
 * `invalid_signature` for an r or an s that is 0 or not below n, a high S under `low_s_only`, and
 * one that does not verify.
 * @return What the completion token's `async_result` gives.
 */
template <class Backend, class Executor, class Policy, class Signature, class Input,
          class CompletionToken>
auto async_verify(Executor const& completion_executor,
                  signing_schemes::ecdsa_sha256_t signing_scheme, Policy verification_policy,
                  Signature const& signature_value, Input const& signing_input,
                  curves::p256::basic_public_key<Backend> const& public_key,
                  CompletionToken&& completion_token) {
    secure::timing_guard const timing_scope;
    return public_key.async_verify(completion_executor, signing_scheme, verification_policy,
                                   signature_value, signing_input,
                                   std::forward<CompletionToken>(completion_token));
}

/**
 * Stops the build: no `async_verify` checks a signature of `Scheme` against this public key.
 *
 * The asynchronous family has the algorithms WebCrypto has, and Ed25519ph on a native backend:
 * Ed25519's and P-256's overloads above are chosen for their keys; this one only when neither is,
 * and it names them.
 *
 * @tparam Backend Ignored: the first template parameter, as on every `async_verify`.
 * @tparam Executor The executor's type.
 * @tparam Scheme A scheme tag.
 * @tparam Policy The policy's type.
 * @tparam Signature The signature's type.
 * @tparam Input The input's type.
 * @tparam PublicKey The public key's type.
 * @tparam CompletionToken The completion token's type.
 * @param completion_executor The executor.
 * @param signing_scheme The scheme.
 * @param verification_policy The policy.
 * @param signature_value The signature.
 * @param signing_input The message or the marker.
 * @param public_key The public key.
 * @param completion_token The completion token.
 */
template <class Backend = void, class Executor, class Scheme, class Policy, class Signature,
          class Input, class PublicKey, class CompletionToken>
    requires(detail::is_scheme_v<Scheme> &&
             !detail::has_async_verifier_v<Scheme, std::remove_cvref_t<PublicKey>>)
void async_verify([[maybe_unused]] Executor const& completion_executor,
                  [[maybe_unused]] Scheme signing_scheme,
                  [[maybe_unused]] Policy verification_policy,
                  [[maybe_unused]] Signature const& signature_value,
                  [[maybe_unused]] Input const& signing_input,
                  [[maybe_unused]] PublicKey const& public_key,
                  [[maybe_unused]] CompletionToken&& completion_token) {
    detail::refuse_async_verify_key<Scheme>();
}

/**
 * Stops the build: an `async_verify` of the arity before the verification policies,
 * `async_verify(executor, scheme, signature, input, public_key, token)`, with no policy after the
 * scheme.
 *
 * The message names the policies the scheme takes on the key (design D9); for a key that has no
 * asynchronous form, it names first the keys `async_verify` takes, as the catch-all of the arity
 * with a policy does, so that adding a policy does not meet a second refusal.
 *
 * @tparam Backend Ignored: the first template parameter, as on every `async_verify`.
 * @tparam Executor The executor's type.
 * @tparam Scheme A scheme tag.
 * @tparam Signature The signature's type, which is no policy.
 * @tparam Input The input's type.
 * @tparam PublicKey The public key's type.
 * @tparam CompletionToken The completion token's type.
 * @param completion_executor The executor.
 * @param signing_scheme The scheme.
 * @param signature_value The signature.
 * @param signing_input The message or the marker.
 * @param public_key The public key.
 * @param completion_token The completion token.
 */
template <class Backend = void, class Executor, class Scheme, class Signature, class Input,
          class PublicKey, class CompletionToken>
    requires(detail::is_scheme_v<Scheme> && !detail::is_policy_v<Signature>)
void async_verify([[maybe_unused]] Executor const& completion_executor,
                  [[maybe_unused]] Scheme signing_scheme,
                  [[maybe_unused]] Signature const& signature_value,
                  [[maybe_unused]] Input const& signing_input,
                  [[maybe_unused]] PublicKey const& public_key,
                  [[maybe_unused]] CompletionToken&& completion_token) {
    if constexpr (detail::has_async_verifier_v<Scheme, std::remove_cvref_t<PublicKey>>) {
        detail::refuse_missing_policy<Scheme, std::remove_cvref_t<PublicKey>>();
    } else {
        detail::refuse_async_verify_key<Scheme>();
    }
}

/**
 * Agrees a shared secret, asynchronously: `key_pair.agree(peer_public_key)` run when the operation
 * is initiated, its result posted to `completion_executor`: X25519's (RFC 7748), or P-256's ECDH
 * raw x coordinate, as WebCrypto's `deriveBits` with ECDH on P-256 gives its 256 bits.
 *
 * The free form of `key_pair.async_agree(completion_executor, peer_public_key, completion_token)`,
 * which it calls.
 *
 * P-256's x coordinate is not a key: a protocol hashes it into its keys (with HKDF, for instance).
 * The key pair and the peer's key are the caller's until the completion. A key pair of an
 * algorithm WebCrypto lacks (secp256k1) stops the build: call its own `agree`.
 *
 * @tparam Keypair An `agreement_keypair` of an algorithm WebCrypto has: a
 * `curves::x25519::basic_keypair<Backend>` or a `curves::p256::basic_keypair<Backend>`.
 * @tparam Executor The executor's type, an Asio executor (an `io_context`'s or a strand's).
 * @tparam PublicKey The peer's public key's type, the key pair's own `public_key_type`.
 * @tparam CompletionToken Any completion token for the signature `completion_token` states.
 * @param completion_executor The executor the completion is posted to.
 * @param key_pair This side's key pair.
 * @param peer_public_key The peer's public key, of the key pair's `public_key_type`: a
 * `curves::x25519::public_key`, or a `curves::p256::basic_public_key` of the key pair's backend,
 * validated when it was made.
 * @param completion_token The completion token, of signature
 * `void(boost::system::error_code, secure::secret<32>)`: the shared secret, or P-256's shared x,
 * big-endian; on an error a secret of zeros (`invalid_state` for an empty key pair,
 * `weak_public_key` on X25519, `backend_failure`).
 * @return What the completion token's `async_result` gives.
 */
template <class Keypair, class Executor, class PublicKey, class CompletionToken>
    requires detail::agrees_with_peer<Keypair, PublicKey>
auto async_agree(Executor const& completion_executor, Keypair const& key_pair,
                 PublicKey const& peer_public_key, CompletionToken&& completion_token) {
    secure::timing_guard const timing_scope;
    if constexpr (!detail::is_x25519_keypair_v<Keypair> && !detail::is_p256_keypair_v<Keypair>) {
        detail::refuse_async_agree_keypair<Keypair>();
    } else {
        return key_pair.async_agree(completion_executor, peer_public_key,
                                    std::forward<CompletionToken>(completion_token));
    }
}

/**
 * Stops the build: `async_agree` takes an agreement key pair (`crypto::agreement_keypair`) and a
 * peer of its own `public_key_type`, and this call does not: an Ed25519 key pair, which signs and
 * does not agree, a key pair of an algorithm WebCrypto lacks (secp256k1), or a peer of another
 * curve, another backend, or bytes, each with its own message.
 *
 * @tparam Keypair The key pair's type, a `keypair`.
 * @tparam Executor The executor's type.
 * @tparam PublicKey The peer's type.
 * @tparam CompletionToken The completion token's type.
 * @param completion_executor The executor.
 * @param key_pair The key pair.
 * @param peer_public_key The peer.
 * @param completion_token The completion token.
 */
template <class Keypair, class Executor, class PublicKey, class CompletionToken>
    requires(keypair<Keypair> && !detail::agrees_with_peer<Keypair, PublicKey>)
void async_agree([[maybe_unused]] Executor const& completion_executor,
                 [[maybe_unused]] Keypair const& key_pair,
                 [[maybe_unused]] PublicKey const& peer_public_key,
                 [[maybe_unused]] CompletionToken&& completion_token) {
    if constexpr (signing_keypair<Keypair> && !agreement_keypair<Keypair>) {
        static_assert(detail::refused_v<Keypair>,
                      "webcpp::crypto: async_agree: Ed25519 key pairs sign; they do not agree: "
                      "convert one with to_x25519() and agree with the X25519 key pair.");
    } else if constexpr (!detail::is_x25519_keypair_v<Keypair> &&
                         !detail::is_p256_keypair_v<Keypair>) {
        detail::refuse_async_agree_keypair<Keypair>();
    } else {
        static_assert(
            detail::refused_v<Keypair>,
            "webcpp::crypto: async_agree: this key pair does not agree with this peer: an "
            "X25519 key pair agrees with a curves::x25519::public_key, a P-256 key pair "
            "with a curves::p256::basic_public_key of its backend.");
    }
}

// The asynchronous members (design D9), declared in their classes and defined here, so that a
// curve's or a cipher's header never includes Asio. Each holds its own guard and initiates as the
// free function, which calls it, does.

template <class Cipher>
template <class Executor, class CompletionToken>
auto ciphers::gcm<Cipher>::async_from_key(Executor const& completion_executor,
                                          std::span<std::uint8_t const> key_bytes,
                                          CompletionToken&& completion_token) {
    secure::timing_guard const timing_scope;
    return detail::initiate_from_key<gcm>(completion_executor, key_bytes,
                                          std::forward<CompletionToken>(completion_token));
}

template <class Cipher>
template <class Executor, class CompletionToken>
auto ciphers::gcm<Cipher>::async_seal(Executor const& completion_executor,
                                      std::span<std::uint8_t const> nonce_bytes,
                                      std::span<std::uint8_t const> associated_data_bytes,
                                      std::span<std::uint8_t> data_bytes,
                                      CompletionToken&& completion_token) {
    secure::timing_guard const timing_scope;
    if constexpr (detail::asynchronous_backend_v<backend>) {
        constexpr bool seals = detail::backend::async_seal<detail::async_engine<backend>, gcm,
                                                           Executor, CompletionToken>;
        static_assert(seals,
                      "webcpp::crypto: this backend completes by itself, and its engine has no "
                      "async_seal: async_seal is not available on it.");
        if constexpr (seals) {
            return detail::async_engine<backend>::seal(
                completion_executor, *this, nonce_bytes, associated_data_bytes, data_bytes,
                std::forward<CompletionToken>(completion_token));
        } else {
            // Never compiled into a program: the assertion above stopped the build.
            return detail::refused_by_engine<decltype(seal(nonce_bytes, associated_data_bytes,
                                                           data_bytes))>(completion_executor,
                                                                         completion_token);
        }
    } else {
        return detail::complete_by_post(
            completion_executor, completion_token,
            [this, nonce_bytes, associated_data_bytes, data_bytes]() noexcept {
                return seal(nonce_bytes, associated_data_bytes, data_bytes);
            });
    }
}

template <class Cipher>
template <class Executor, class CompletionToken>
auto ciphers::gcm<Cipher>::async_open(Executor const& completion_executor,
                                      std::span<std::uint8_t const> nonce_bytes,
                                      std::span<std::uint8_t const> associated_data_bytes,
                                      std::span<std::uint8_t> data_bytes,
                                      std::span<std::uint8_t const> tag_bytes,
                                      CompletionToken&& completion_token) {
    secure::timing_guard const timing_scope;
    if constexpr (detail::asynchronous_backend_v<backend>) {
        constexpr bool opens = detail::backend::async_open<detail::async_engine<backend>, gcm,
                                                           Executor, CompletionToken>;
        static_assert(opens,
                      "webcpp::crypto: this backend completes by itself, and its engine has no "
                      "async_open: async_open is not available on it.");
        if constexpr (opens) {
            return detail::async_engine<backend>::open(
                completion_executor, *this, nonce_bytes, associated_data_bytes, data_bytes,
                tag_bytes, std::forward<CompletionToken>(completion_token));
        } else {
            // Never compiled into a program: the assertion above stopped the build.
            return detail::refused_by_engine<decltype(open(
                nonce_bytes, associated_data_bytes, data_bytes, tag_bytes))>(completion_executor,
                                                                             completion_token);
        }
    } else {
        return detail::complete_by_post(
            completion_executor, completion_token,
            [this, nonce_bytes, associated_data_bytes, data_bytes, tag_bytes]() noexcept {
                return open(nonce_bytes, associated_data_bytes, data_bytes, tag_bytes);
            });
    }
}

template <class Family, class Backend>
template <class Executor, class CompletionToken>
auto ciphers::basic_chacha20_poly1305<Family, Backend>::async_from_key(
    Executor const& completion_executor, std::span<std::uint8_t const> key_bytes,
    CompletionToken&& completion_token) {
    secure::timing_guard const timing_scope;
    if constexpr (detail::asynchronous_backend_v<Backend>) {
        detail::refuse_on_asynchronous_backend<Family, Backend>();
    } else {
        return detail::complete_by_post(
            completion_executor, completion_token,
            [key_bytes]() noexcept { return basic_chacha20_poly1305::from_key(key_bytes); });
    }
}

template <class Family, class Backend>
template <class Executor, class CompletionToken>
auto ciphers::basic_chacha20_poly1305<Family, Backend>::async_seal(
    Executor const& completion_executor, std::span<std::uint8_t const> nonce_bytes,
    std::span<std::uint8_t const> associated_data_bytes, std::span<std::uint8_t> data_bytes,
    CompletionToken&& completion_token) {
    secure::timing_guard const timing_scope;
    if constexpr (detail::asynchronous_backend_v<Backend>) {
        detail::refuse_on_asynchronous_backend<Family, Backend>();
    } else {
        return detail::complete_by_post(
            completion_executor, completion_token,
            [this, nonce_bytes, associated_data_bytes, data_bytes]() noexcept {
                return seal(nonce_bytes, associated_data_bytes, data_bytes);
            });
    }
}

template <class Family, class Backend>
template <class Executor, class CompletionToken>
auto ciphers::basic_chacha20_poly1305<Family, Backend>::async_open(
    Executor const& completion_executor, std::span<std::uint8_t const> nonce_bytes,
    std::span<std::uint8_t const> associated_data_bytes, std::span<std::uint8_t> data_bytes,
    std::span<std::uint8_t const> tag_bytes, CompletionToken&& completion_token) {
    secure::timing_guard const timing_scope;
    if constexpr (detail::asynchronous_backend_v<Backend>) {
        detail::refuse_on_asynchronous_backend<Family, Backend>();
    } else {
        return detail::complete_by_post(
            completion_executor, completion_token,
            [this, nonce_bytes, associated_data_bytes, data_bytes, tag_bytes]() noexcept {
                return open(nonce_bytes, associated_data_bytes, data_bytes, tag_bytes);
            });
    }
}

template <class Family, class Backend>
template <class Executor, class CompletionToken>
auto ciphers::basic_chacha20<Family, Backend>::async_from_key(
    Executor const& completion_executor, std::span<std::uint8_t const> key_bytes,
    CompletionToken&& completion_token) {
    secure::timing_guard const timing_scope;
    if constexpr (detail::asynchronous_backend_v<Backend>) {
        detail::refuse_on_asynchronous_backend<Family, Backend>();
    } else {
        return detail::complete_by_post(
            completion_executor, completion_token,
            [key_bytes]() noexcept { return basic_chacha20::from_key(key_bytes); });
    }
}

template <class Family, class Backend>
template <class Executor, class CompletionToken>
auto ciphers::basic_chacha20<Family, Backend>::async_apply_keystream(
    Executor const& completion_executor, std::span<std::uint8_t const> nonce_bytes,
    std::span<std::uint8_t> data_bytes, counter_type initial_counter,
    CompletionToken&& completion_token) {
    secure::timing_guard const timing_scope;
    if constexpr (detail::asynchronous_backend_v<Backend>) {
        detail::refuse_on_asynchronous_backend<Family, Backend>();
    } else {
        return detail::complete_by_post(
            completion_executor, completion_token,
            [this, nonce_bytes, data_bytes, initial_counter]() noexcept {
                return apply_keystream(nonce_bytes, data_bytes, initial_counter);
            });
    }
}

template <class Backend>
template <class Executor, class CompletionToken>
auto authenticators::poly1305<Backend>::async_authenticate(
    Executor const& completion_executor, std::span<std::uint8_t const> key_bytes,
    std::span<std::uint8_t const> message_bytes, CompletionToken&& completion_token) {
    secure::timing_guard const timing_scope;
    if constexpr (detail::asynchronous_backend_v<Backend>) {
        detail::refuse_on_asynchronous_backend<families::poly1305, Backend>();
    } else {
        return detail::complete_by_post(completion_executor, completion_token,
                                        [key_bytes, message_bytes]() noexcept {
                                            return poly1305::authenticate(key_bytes, message_bytes);
                                        });
    }
}

template <class Backend>
template <class Executor, class CompletionToken>
auto authenticators::poly1305<Backend>::async_verify(Executor const& completion_executor,
                                                     std::span<std::uint8_t const> key_bytes,
                                                     std::span<std::uint8_t const> message_bytes,
                                                     std::span<std::uint8_t const> tag_bytes,
                                                     CompletionToken&& completion_token) {
    secure::timing_guard const timing_scope;
    if constexpr (detail::asynchronous_backend_v<Backend>) {
        detail::refuse_on_asynchronous_backend<families::poly1305, Backend>();
    } else {
        return detail::complete_by_post(completion_executor, completion_token,
                                        [key_bytes, message_bytes, tag_bytes]() noexcept {
                                            return poly1305::verify(key_bytes, message_bytes,
                                                                    tag_bytes);
                                        });
    }
}

template <class Family, class Backend>
template <class Executor, class CompletionToken>
auto secret_key_encryption::basic_secretbox<Family, Backend>::async_from_key(
    Executor const& completion_executor, std::span<std::uint8_t const> key_bytes,
    CompletionToken&& completion_token) {
    secure::timing_guard const timing_scope;
    if constexpr (detail::asynchronous_backend_v<Backend>) {
        detail::refuse_on_asynchronous_backend<Family, Backend>();
    } else {
        return detail::complete_by_post(
            completion_executor, completion_token,
            [key_bytes]() noexcept { return basic_secretbox::from_key(key_bytes); });
    }
}

template <class Family, class Backend>
template <class Executor, class CompletionToken>
auto secret_key_encryption::basic_secretbox<Family, Backend>::async_seal(
    Executor const& completion_executor, std::span<std::uint8_t const> nonce_bytes,
    std::span<std::uint8_t> data_bytes, CompletionToken&& completion_token) {
    secure::timing_guard const timing_scope;
    if constexpr (detail::asynchronous_backend_v<Backend>) {
        detail::refuse_on_asynchronous_backend<Family, Backend>();
    } else {
        return detail::complete_by_post(
            completion_executor, completion_token,
            [this, nonce_bytes, data_bytes]() noexcept { return seal(nonce_bytes, data_bytes); });
    }
}

template <class Family, class Backend>
template <class Executor, class CompletionToken>
auto secret_key_encryption::basic_secretbox<Family, Backend>::async_open(
    Executor const& completion_executor, std::span<std::uint8_t const> nonce_bytes,
    std::span<std::uint8_t> data_bytes, std::span<std::uint8_t const> tag_bytes,
    CompletionToken&& completion_token) {
    secure::timing_guard const timing_scope;
    if constexpr (detail::asynchronous_backend_v<Backend>) {
        detail::refuse_on_asynchronous_backend<Family, Backend>();
    } else {
        return detail::complete_by_post(completion_executor, completion_token,
                                        [this, nonce_bytes, data_bytes, tag_bytes]() noexcept {
                                            return open(nonce_bytes, data_bytes, tag_bytes);
                                        });
    }
}

template <class Family, class Backend>
template <class Executor, class CompletionToken>
auto public_key_encryption::basic_box<Family, Backend>::async_seal(
    Executor const& completion_executor, std::span<std::uint8_t const> nonce_bytes,
    std::span<std::uint8_t> data_bytes, CompletionToken&& completion_token) {
    secure::timing_guard const timing_scope;
    if constexpr (detail::asynchronous_backend_v<Backend>) {
        detail::refuse_on_asynchronous_backend<Family, Backend>();
    } else {
        return detail::complete_by_post(
            completion_executor, completion_token,
            [this, nonce_bytes, data_bytes]() noexcept { return seal(nonce_bytes, data_bytes); });
    }
}

template <class Family, class Backend>
template <class Executor, class CompletionToken>
auto public_key_encryption::basic_box<Family, Backend>::async_open(
    Executor const& completion_executor, std::span<std::uint8_t const> nonce_bytes,
    std::span<std::uint8_t> data_bytes, std::span<std::uint8_t const> tag_bytes,
    CompletionToken&& completion_token) {
    secure::timing_guard const timing_scope;
    if constexpr (detail::asynchronous_backend_v<Backend>) {
        detail::refuse_on_asynchronous_backend<Family, Backend>();
    } else {
        return detail::complete_by_post(completion_executor, completion_token,
                                        [this, nonce_bytes, data_bytes, tag_bytes]() noexcept {
                                            return open(nonce_bytes, data_bytes, tag_bytes);
                                        });
    }
}

template <class Backend>
template <class Executor, class CompletionToken>
auto curves::ed25519::basic_keypair<Backend>::async_from_secret(
    Executor const& completion_executor, std::span<std::uint8_t const> seed_bytes,
    CompletionToken&& completion_token) {
    secure::timing_guard const timing_scope;
    return detail::initiate_from_secret<basic_keypair>(
        completion_executor, seed_bytes, std::forward<CompletionToken>(completion_token));
}

template <class Backend>
template <class Executor, class CompletionToken>
auto curves::ed25519::basic_keypair<Backend>::async_generate(Executor const& completion_executor,
                                                             CompletionToken&& completion_token) {
    secure::timing_guard const timing_scope;
    return detail::initiate_generate<basic_keypair>(
        completion_executor, std::forward<CompletionToken>(completion_token));
}

template <class Backend>
template <class Executor, class Scheme, class Input, class CompletionToken>
auto curves::ed25519::basic_keypair<Backend>::async_sign(Executor const& completion_executor,
                                                         Scheme signing_scheme,
                                                         Input const& message_input,
                                                         CompletionToken&& completion_token) const {
    secure::timing_guard const timing_scope;
    if constexpr (detail::ed25519ph_on_browser_v<basic_keypair, Scheme>) {
        detail::refuse_ed25519ph_on_asynchronous_backend<Backend>();
    } else {
        return detail::initiate_sign(completion_executor, *this, signing_scheme, message_input,
                                     std::forward<CompletionToken>(completion_token));
    }
}

template <class Backend, class Executor, class Scheme, class Policy, class Signature, class Input,
          class CompletionToken>
auto curves::ed25519::public_key::async_verify(Executor const& completion_executor,
                                               [[maybe_unused]] Scheme signing_scheme,
                                               [[maybe_unused]] Policy verification_policy,
                                               Signature const& signature_value,
                                               Input const& message_input,
                                               CompletionToken&& completion_token) const {
    secure::timing_guard const timing_scope;
    if constexpr (std::is_same_v<Scheme, signing_schemes::eddsa_prehashed_t> &&
                  detail::asynchronous_backend_v<Backend>) {
        detail::refuse_ed25519ph_on_asynchronous_backend<Backend>();
    } else {
        return detail::initiate_verify_ed25519<Backend, Scheme, Policy>(
            completion_executor, signature_value, message_input, *this,
            std::forward<CompletionToken>(completion_token));
    }
}

template <class Backend>
template <class Executor, class CompletionToken>
auto curves::x25519::basic_keypair<Backend>::async_from_secret(
    Executor const& completion_executor, std::span<std::uint8_t const> secret_bytes,
    CompletionToken&& completion_token) {
    secure::timing_guard const timing_scope;
    return detail::initiate_from_secret<basic_keypair>(
        completion_executor, secret_bytes, std::forward<CompletionToken>(completion_token));
}

template <class Backend>
template <class Executor, class CompletionToken>
auto curves::x25519::basic_keypair<Backend>::async_generate(Executor const& completion_executor,
                                                            CompletionToken&& completion_token) {
    secure::timing_guard const timing_scope;
    return detail::initiate_generate<basic_keypair>(
        completion_executor, std::forward<CompletionToken>(completion_token));
}

template <class Backend>
template <class Executor, class CompletionToken>
// NOLINTNEXTLINE(modernize-use-nodiscard): a callback's completion token makes it return void
auto curves::x25519::basic_keypair<Backend>::async_agree(Executor const& completion_executor,
                                                         public_key_type const& peer_key,
                                                         CompletionToken&& completion_token) const {
    secure::timing_guard const timing_scope;
    if constexpr (detail::asynchronous_backend_v<Backend>) {
        constexpr bool agrees =
            detail::backend::async_agree<detail::async_engine<Backend>, basic_keypair,
                                         std::remove_cvref_t<decltype(peer_key)>, Executor,
                                         CompletionToken>;
        static_assert(agrees,
                      "webcpp::crypto: this backend completes by itself, and its engine has no "
                      "async_agree: async_agree is not available on it.");
        if constexpr (agrees) {
            return detail::async_engine<Backend>::agree(
                completion_executor, *this, peer_key,
                std::forward<CompletionToken>(completion_token));
        } else {
            // Never compiled into a program: the assertion above stopped the build.
            return detail::refused_by_engine<decltype(agree(peer_key))>(completion_executor,
                                                                        completion_token);
        }
    } else {
        return detail::complete_by_post(completion_executor, completion_token,
                                        [this, &peer_key]() noexcept { return agree(peer_key); });
    }
}

template <class Backend>
template <class Executor, class CompletionToken>
auto curves::p256::basic_keypair<Backend>::async_from_secret(
    Executor const& completion_executor, std::span<std::uint8_t const> secret_scalar,
    CompletionToken&& completion_token) {
    secure::timing_guard const timing_scope;
    return detail::initiate_from_secret<basic_keypair>(
        completion_executor, secret_scalar, std::forward<CompletionToken>(completion_token));
}

template <class Backend>
template <class Executor, class CompletionToken>
auto curves::p256::basic_keypair<Backend>::async_generate(Executor const& completion_executor,
                                                          CompletionToken&& completion_token) {
    secure::timing_guard const timing_scope;
    return detail::initiate_generate<basic_keypair>(
        completion_executor, std::forward<CompletionToken>(completion_token));
}

template <class Backend>
template <class Executor, class Scheme, class Input, class CompletionToken>
// NOLINTNEXTLINE(modernize-use-nodiscard): a callback's completion token makes it return void
auto curves::p256::basic_keypair<Backend>::async_sign(Executor const& completion_executor,
                                                      Scheme signing_scheme,
                                                      Input const& signing_input,
                                                      CompletionToken&& completion_token) const {
    secure::timing_guard const timing_scope;
    return detail::initiate_sign(completion_executor, *this, signing_scheme, signing_input,
                                 std::forward<CompletionToken>(completion_token));
}

template <class Backend>
template <class Executor, class CompletionToken>
auto curves::p256::basic_keypair<Backend>::async_agree(Executor const& completion_executor,
                                                       basic_public_key<Backend> const& peer_key,
                                                       CompletionToken&& completion_token) const {
    secure::timing_guard const timing_scope;
    if constexpr (detail::asynchronous_backend_v<Backend>) {
        constexpr bool agrees =
            detail::backend::async_agree<detail::async_engine<Backend>, basic_keypair,
                                         std::remove_cvref_t<decltype(peer_key)>, Executor,
                                         CompletionToken>;
        static_assert(agrees,
                      "webcpp::crypto: this backend completes by itself, and its engine has no "
                      "async_agree: async_agree is not available on it.");
        if constexpr (agrees) {
            return detail::async_engine<Backend>::agree(
                completion_executor, *this, peer_key,
                std::forward<CompletionToken>(completion_token));
        } else {
            // Never compiled into a program: the assertion above stopped the build.
            return detail::refused_by_engine<decltype(agree(peer_key))>(completion_executor,
                                                                        completion_token);
        }
    } else {
        return detail::complete_by_post(completion_executor, completion_token,
                                        [this, &peer_key]() noexcept { return agree(peer_key); });
    }
}

template <class Backend>
template <class Executor, class Scheme, class Policy, class Signature, class Input,
          class CompletionToken>
// NOLINTNEXTLINE(modernize-use-nodiscard): a callback's completion token makes it return void
auto curves::p256::basic_public_key<Backend>::async_verify(
    Executor const& completion_executor, [[maybe_unused]] Scheme signing_scheme,
    Policy verification_policy, Signature const& signature_value, Input const& signing_input,
    CompletionToken&& completion_token) const {
    secure::timing_guard const timing_scope;
    if constexpr (!std::is_same_v<Scheme, signing_schemes::ecdsa_sha256_t>) {
        static_assert(
            detail::refused_v<Scheme>,
            "webcpp::crypto: a P-256 public key verifies crypto::signing_schemes::ecdsa_sha256.");
    } else if constexpr (!detail::check_policy<Policy, signing_schemes::ecdsa_sha256_t,
                                               basic_public_key>() ||
                         !detail::check_signature<ecdsa_signature, Signature,
                                                  signing_schemes::ecdsa_sha256_t>()) {
        // Never compiled into a program: check_policy or check_signature stopped the build.
    } else if constexpr (!detail::input_valid_v<signing_schemes::ecdsa_sha256_t, Input, Backend>) {
        detail::check_input<signing_schemes::ecdsa_sha256_t, Input, Backend>();
    } else if constexpr (detail::asynchronous_backend_v<Backend>) {
        return webcpp::asio_backend::async_initiate<CompletionToken,
                                                    void(boost::system::error_code)>(
            detail::p256_engine_verify_initiation<Backend>{}, completion_token, completion_executor,
            verification_policy, signature_value, detail::kept_input(signing_input), this);
    } else {
        return detail::complete_by_post(
            completion_executor, completion_token,
            [this, verification_policy, signature_value,
             kept = detail::kept_input(signing_input)]() noexcept -> boost::system::result<void> {
                return verify(signing_schemes::ecdsa_sha256, verification_policy, signature_value,
                              kept);
            });
    }
}

namespace detail {

/**
 * Whether a suite's key pairs are on a backend that completes by itself (the browser's).
 *
 * @tparam Suite The suite.
 */
template <class Suite>
inline constexpr bool hpke_keys_complete_by_themselves_v =
    asynchronous_backend_v<typename hpke_backends_t<Suite>::key_backend>;

/**
 * Whether a suite's AEAD is on a backend that completes by itself.
 *
 * @tparam Suite The suite.
 */
template <class Suite>
inline constexpr bool hpke_cipher_completes_by_itself_v =
    asynchronous_backend_v<typename hpke_backends_t<Suite>::cipher_backend>;

/**
 * Whether a suite's asynchronous setups and single-shot calls are composed operations over their
 * steps' asynchronous forms (design D11): a step of the suite completes by itself. A suite whose
 * backends are all synchronous keeps the post of `hpke_complete`.
 *
 * @tparam Suite The suite.
 */
template <class Suite>
inline constexpr bool hpke_composes_v =
    hpke_keys_complete_by_themselves_v<Suite> || hpke_cipher_completes_by_itself_v<Suite>;

/** The operations of `hpke_async_chain`, one per asynchronous HPKE entry. */
namespace hpke_operations {

/** `async_begin_sending`, and the test seam's asynchronous form. */
struct begin_sending {};

/** `async_begin_receiving`. */
struct begin_receiving {};

/** The single-shot `async_seal`. */
struct seal_single_shot {};

/** The single-shot `async_open`. */
struct open_single_shot {};

/** `async_derive_from_seed`. */
struct derive_from_seed {};

}  // namespace hpke_operations

/**
 * Whether `Arguments`, the arguments before the completion token, are one of an operation's four
 * argument lists (design B2's concepts); a call that is none keeps `hpke_complete`, whose
 * synchronous call stops the build with the message that lists them.
 *
 * @tparam Suite The suite.
 * @tparam Operation An `hpke_operations` tag.
 * @tparam Arguments The arguments' types.
 * @return Whether the operation takes them.
 */
template <class Suite, class Operation, class... Arguments>
[[nodiscard]] consteval bool hpke_operation_takes() noexcept {
    if constexpr (std::is_same_v<Operation, hpke_operations::begin_sending>) {
        return hpke_sending_arguments<Suite, Arguments...>;
    } else if constexpr (std::is_same_v<Operation, hpke_operations::begin_receiving>) {
        return hpke_receiving_arguments<Suite, Arguments...>;
    } else if constexpr (std::is_same_v<Operation, hpke_operations::seal_single_shot>) {
        return hpke_sealing_arguments<Suite, Arguments...>;
    } else {
        return hpke_opening_arguments<Suite, Arguments...>;
    }
}

/**
 * `hpke_operation_takes` of every argument but the last, the completion token.
 *
 * @tparam Suite The suite.
 * @tparam Operation An `hpke_operations` tag.
 * @tparam Arguments The arguments, then the completion token's type.
 * @return Whether the operation takes the arguments before the token.
 */
template <class Suite, class Operation, class... Arguments>
[[nodiscard]] consteval bool hpke_takes_before_token() noexcept {
    if constexpr (sizeof...(Arguments) == 0) {
        return false;
    } else {
        using all = std::tuple<Arguments...>;
        return []<std::size_t... Index>(std::index_sequence<Index...>) {
            return hpke_operation_takes<Suite, Operation, std::tuple_element_t<Index, all>...>();
        }(std::make_index_sequence<sizeof...(Arguments) - 1>{});
    }
}

/**
 * What an HPKE composed operation reads of its call (design D11): the keys the caller's until the
 * completion (by address), the public keys and the encapsulated key copied, the views of bytes by
 * value, and the pre-shared key's two views; each of the four argument lists of a setup or a
 * single-shot call made into it by the overload of its mode.
 *
 * @tparam Suite The suite.
 */
template <class Suite>
struct hpke_chain_inputs {
    /** The key pair. */
    using keypair_type = Suite::recipient_keypair_type;
    /** A public key. */
    using public_key_type = Suite::public_key_type;
    /** The encapsulated key. */
    using encapsulated_key_type = Suite::encapsulated_key_type;
    /** A view of bytes. */
    using bytes = std::span<std::uint8_t const>;
    /** A view of writable bytes. */
    using output_bytes = std::span<std::uint8_t>;
    /** The pre-shared key. */
    using shared_key = public_key_encryption::hpke::pre_shared_key;

    /** `pkR`, sending. */
    std::optional<public_key_type> recipient_public_key;
    /** `skS`, sending in auth modes. */
    keypair_type const* sender_keypair = nullptr;
    /** `enc`, receiving. */
    std::optional<encapsulated_key_type> encapsulated_key;
    /** `skR`, receiving. */
    keypair_type const* recipient_keypair = nullptr;
    /** `pkS`, receiving in auth modes. */
    std::optional<public_key_type> sender_public_key;
    /** `info`. */
    bytes application_info;
    /** The pre-shared key, psk modes. */
    std::optional<shared_key> pre_shared_key;
    /** `aad` of a single-shot call. */
    bytes associated_data;
    /** The plaintext of a seal, the ciphertext of an open. */
    bytes message_input;
    /** The ciphertext of a seal, the plaintext of an open. */
    output_bytes message_output;
    /** `derive_from_seed`'s seed, or the test seam's `ikmE`. */
    std::optional<bytes> seed;

    /** Whether the mode is an auth mode. */
    [[nodiscard]] bool authenticated() const noexcept {
        return sender_keypair != nullptr || sender_public_key.has_value();
    }

    /** `begin_sending`'s base mode. */
    [[nodiscard]] static hpke_chain_inputs sending(public_key_type const& recipient_key,
                                                   bytes info) noexcept {
        hpke_chain_inputs made;
        made.recipient_public_key.emplace(recipient_key);
        made.application_info = info;
        return made;
    }

    /** psk mode. */
    [[nodiscard]] static hpke_chain_inputs sending(public_key_type const& recipient_key, bytes info,
                                                   shared_key const& shared) noexcept {
        auto made = sending(recipient_key, info);
        made.pre_shared_key.emplace(shared);
        return made;
    }

    /** auth mode. */
    [[nodiscard]] static hpke_chain_inputs sending(public_key_type const& recipient_key, bytes info,
                                                   keypair_type const& sender) noexcept {
        auto made = sending(recipient_key, info);
        made.sender_keypair = &sender;
        return made;
    }

    /** auth_psk mode. */
    [[nodiscard]] static hpke_chain_inputs sending(public_key_type const& recipient_key, bytes info,
                                                   shared_key const& shared,
                                                   keypair_type const& sender) noexcept {
        auto made = sending(recipient_key, info, shared);
        made.sender_keypair = &sender;
        return made;
    }

    /** `begin_receiving`'s base mode. */
    [[nodiscard]] static hpke_chain_inputs receiving(encapsulated_key_type const& encapsulated,
                                                     keypair_type const& recipient,
                                                     bytes info) noexcept {
        hpke_chain_inputs made;
        made.encapsulated_key.emplace(encapsulated);
        made.recipient_keypair = &recipient;
        made.application_info = info;
        return made;
    }

    /** psk mode. */
    [[nodiscard]] static hpke_chain_inputs receiving(encapsulated_key_type const& encapsulated,
                                                     keypair_type const& recipient, bytes info,
                                                     shared_key const& shared) noexcept {
        auto made = receiving(encapsulated, recipient, info);
        made.pre_shared_key.emplace(shared);
        return made;
    }

    /** auth mode. */
    [[nodiscard]] static hpke_chain_inputs receiving(encapsulated_key_type const& encapsulated,
                                                     keypair_type const& recipient, bytes info,
                                                     public_key_type const& sender) noexcept {
        auto made = receiving(encapsulated, recipient, info);
        made.sender_public_key.emplace(sender);
        return made;
    }

    /** auth_psk mode. */
    [[nodiscard]] static hpke_chain_inputs receiving(encapsulated_key_type const& encapsulated,
                                                     keypair_type const& recipient, bytes info,
                                                     shared_key const& shared,
                                                     public_key_type const& sender) noexcept {
        auto made = receiving(encapsulated, recipient, info, shared);
        made.sender_public_key.emplace(sender);
        return made;
    }

    /** The single-shot `seal`, every mode: `begin_sending`'s, then the message. */
    template <class... Mode>
    [[nodiscard]] static hpke_chain_inputs sealing(public_key_type const& recipient_key, bytes info,
                                                   bytes associated, bytes plaintext,
                                                   output_bytes ciphertext,
                                                   Mode const&... mode) noexcept {
        auto made = sending(recipient_key, info, mode...);
        made.associated_data = associated;
        made.message_input = plaintext;
        made.message_output = ciphertext;
        return made;
    }

    /** The single-shot `open`, every mode: `begin_receiving`'s, then the message. */
    template <class... Mode>
    [[nodiscard]] static hpke_chain_inputs opening(encapsulated_key_type const& encapsulated,
                                                   keypair_type const& recipient, bytes info,
                                                   bytes associated, bytes ciphertext,
                                                   output_bytes plaintext,
                                                   Mode const&... mode) noexcept {
        auto made = receiving(encapsulated, recipient, info, mode...);
        made.associated_data = associated;
        made.message_input = ciphertext;
        made.message_output = plaintext;
        return made;
    }
};

/**
 * The inputs of an operation's call.
 *
 * @tparam Suite The suite.
 * @tparam Operation An `hpke_operations` tag, not `derive_from_seed`.
 * @param arguments One of the operation's four argument lists.
 * @return The inputs.
 */
template <class Suite, class Operation, class... Arguments>
[[nodiscard]] hpke_chain_inputs<Suite> hpke_inputs_of(Arguments&&... arguments) noexcept {
    using inputs = hpke_chain_inputs<Suite>;
    if constexpr (std::is_same_v<Operation, hpke_operations::begin_sending>) {
        return inputs::sending(arguments...);
    } else if constexpr (std::is_same_v<Operation, hpke_operations::begin_receiving>) {
        return inputs::receiving(arguments...);
    } else if constexpr (std::is_same_v<Operation, hpke_operations::seal_single_shot>) {
        return inputs::sealing(arguments...);
    } else {
        return inputs::opening(arguments...);
    }
}

/**
 * The state of an HPKE composed operation: its inputs and every value of its steps, the
 * secrets among them in `secure::secret`s and the key schedule's own, wiped when the state is
 * destroyed, at the completion or when the operation is abandoned.
 *
 * @tparam Suite The suite.
 */
template <class Suite>
struct hpke_chain_state {
    /** The inputs. */
    using inputs_type = hpke_chain_inputs<Suite>;
    /** The key encapsulation. */
    using key_encapsulation = Suite::key_encapsulation_type;
    /** The DHKEM on the key backend. */
    using dhkem = hpke_setup<Suite>::dhkem;

    /**
     * The state of a call.
     *
     * @param made_inputs The call's inputs.
     */
    explicit hpke_chain_state(inputs_type&& made_inputs) noexcept
        : inputs(std::move(made_inputs)) {}

    /** Not copyable: secrets, and the steps hold references into it. */
    hpke_chain_state(hpke_chain_state const&) = delete;
    /** Not copyable. */
    hpke_chain_state& operator=(hpke_chain_state const&) = delete;
    /** Not movable: the steps hold references into it. */
    hpke_chain_state(hpke_chain_state&&) = delete;
    /** Not movable. */
    hpke_chain_state& operator=(hpke_chain_state&&) = delete;
    /** Its secrets wipe themselves. */
    ~hpke_chain_state() = default;

    /** The inputs. */
    inputs_type inputs;
    /** The ephemeral key pair (sending) or the derived one (`derive_from_seed`). */
    std::optional<typename Suite::recipient_keypair_type> keypair;
    /** `pkE`, receiving. */
    std::optional<typename Suite::public_key_type> ephemeral_public_key;
    /** The secret key derived from a seed, imported by `async_from_secret`. */
    secure::secret<key_encapsulation::secret_key_size> derived_secret;
    /** The agreements, one or two (`dh`). */
    secure::secret<2 * dhkem::agreement_size> agreements;
    /** The agreements written. */
    std::size_t agreement_count = 0;
    /** `kem_context`: `enc`, `pkRm` and, authenticated, `pkSm`; public. */
    std::array<std::uint8_t, 3 * key_encapsulation::public_key_size> kem_context{};
    /** Its length. */
    std::size_t kem_context_size = 0;
    /** `enc`, sending. */
    Suite::encapsulated_key_type encapsulated_key{};
    /** The key schedule's values, once derived (wiped when the state is destroyed). */
    std::optional<hpke_schedule<Suite>> schedule;
    /** The context's core, once keyed. */
    hpke_context_core<Suite> core;

    /**
     * Appends a serialized public key to `kem_context`.
     *
     * @param part Its bytes.
     */
    void add_context(std::span<std::uint8_t const> part) noexcept {
        std::ranges::copy(part,
                          kem_context.begin() + static_cast<std::ptrdiff_t>(kem_context_size));
        kem_context_size += part.size();
    }
};

/**
 * Storage for a composed operation's state from the handler's associated allocator (`async.hpp`
 * allocates nothing of the program's but through it), whose address stays while the operation
 * moves from step to step: each step reads a key pair, a peer's key or an AEAD by reference until
 * its completion. The allocator is kept beside the state, its type erased.
 *
 * @tparam State The state.
 */
template <class State>
class hpke_chain_storage {
public:
    /** Empty. */
    hpke_chain_storage() noexcept = default;

    /**
     * Takes the state; the source is empty.
     *
     * @param moved_from The source.
     */
    hpke_chain_storage(hpke_chain_storage&& moved_from) noexcept
        : state_(std::exchange(moved_from.state_, nullptr)), release_(moved_from.release_) {}

    /** Not copyable: one owner. */
    hpke_chain_storage(hpke_chain_storage const&) = delete;
    /** Not copy-assignable. */
    hpke_chain_storage& operator=(hpke_chain_storage const&) = delete;
    /** Not move-assignable. */
    hpke_chain_storage& operator=(hpke_chain_storage&&) = delete;

    /** Destroys the state, its secrets wiped, and frees it through its allocator. */
    ~hpke_chain_storage() { reset(); }

    /**
     * Destroys the state, its secrets wiped, and frees it through its allocator, now: before the
     * operation's handler runs, as Asio asks of memory from the handler's associated allocator.
     */
    void reset() noexcept {
        if (state_ != nullptr) {
            release_(std::exchange(state_, nullptr));
        }
    }

    /**
     * Makes the state.
     *
     * @param allocator The handler's associated allocator.
     * @param arguments The state's constructor's arguments.
     * @return The state.
     */
    template <class Allocator, class... Arguments>
    State& make(Allocator const& allocator, Arguments&&... arguments) {
        using node_type = node<Allocator>;
        using node_allocator = std::allocator_traits<Allocator>::template rebind_alloc<node_type>;
        using traits = std::allocator_traits<node_allocator>;
        node_allocator made_allocator(allocator);
        node_type* const made = traits::allocate(made_allocator, 1);
        traits::construct(made_allocator, made, allocator, std::forward<Arguments>(arguments)...);
        state_ = made;
        release_ = &release<Allocator>;
        return *state_;
    }

    /**
     * The state.
     *
     * @return The state `make` made.
     */
    [[nodiscard]] State& operator*() const noexcept { return *state_; }

private:
    template <class Allocator>
    struct node : State {
        template <class... Arguments>
        explicit node(Allocator const& kept_allocator, Arguments&&... arguments)
            : State(std::forward<Arguments>(arguments)...), allocator(kept_allocator) {}

        Allocator allocator;
    };

    template <class Allocator>
    static void release(State* state) noexcept {
        using node_type = node<Allocator>;
        using node_allocator = std::allocator_traits<Allocator>::template rebind_alloc<node_type>;
        using traits = std::allocator_traits<node_allocator>;
        auto* const made = static_cast<node_type*>(state);
        node_allocator made_allocator(made->allocator);
        traits::destroy(made_allocator, made);
        traits::deallocate(made_allocator, made, 1);
    }

    State* state_ = nullptr;
    void (*release_)(State*) noexcept = nullptr;
};

/**
 * The completion signature of an operation.
 *
 * @tparam Suite The suite.
 * @tparam Operation An `hpke_operations` tag.
 */
template <class Suite, class Operation>
struct hpke_chain_signature;

/** The completion signature of `begin_sending`. @tparam Suite The suite. */
template <class Suite>
struct hpke_chain_signature<Suite, hpke_operations::begin_sending> {
    /** The sender's context. */
    using value_type = Suite::sender_context_type;
    /** `void(error_code, sender_context_type)`. */
    using type = void(boost::system::error_code, value_type);
};

/** The completion signature of `begin_receiving`. @tparam Suite The suite. */
template <class Suite>
struct hpke_chain_signature<Suite, hpke_operations::begin_receiving> {
    /** The recipient's context. */
    using value_type = Suite::recipient_context_type;
    /** `void(error_code, recipient_context_type)`. */
    using type = void(boost::system::error_code, value_type);
};

/** The completion signature of the single-shot `seal`. @tparam Suite The suite. */
template <class Suite>
struct hpke_chain_signature<Suite, hpke_operations::seal_single_shot> {
    /** The encapsulated key. */
    using value_type = Suite::encapsulated_key_type;
    /** `void(error_code, encapsulated_key_type)`. */
    using type = void(boost::system::error_code, value_type);
};

/** The completion signature of the single-shot `open`. @tparam Suite The suite. */
template <class Suite>
struct hpke_chain_signature<Suite, hpke_operations::open_single_shot> {
    /** None. */
    using value_type = void;
    /** `void(error_code)`. */
    using type = void(boost::system::error_code);
};

/** The completion signature of `derive_from_seed`. @tparam Suite The suite. */
template <class Suite>
struct hpke_chain_signature<Suite, hpke_operations::derive_from_seed> {
    /** The key pair. */
    using value_type = Suite::recipient_keypair_type;
    /** `void(error_code, recipient_keypair_type)`. */
    using type = void(boost::system::error_code, value_type);
};

/**
 * Starts a composed operation's step with the operation itself as the step's handler, through a
 * function pointer: the step completes into the operation, which starts the next step, a loop of
 * asynchronous operations each started once the call that started the last has returned. The
 * pointer keeps that loop out of the analysis of calls (misc-no-recursion), as Beast's layers do.
 *
 * @tparam Self The composed operation's `self`.
 * @tparam Step The step's start, called with `self`.
 * @param self The composed operation, moved into the step.
 * @param step The step's start.
 */
template <class Self, class Step>
void start_composed_step(Self&& self, Step& step) {
    void (*const call)(Self&&, Step&) = [](Self&& owned, Step& started) {
        started(std::forward<Self>(owned));
    };
    call(std::forward<Self>(self), step);
}

/**
 * One composed operation per asynchronous HPKE entry on a suite with a step on a backend that
 * completes by itself (design D11), an `asio::async_compose` state machine: its steps run in
 * order, each its asynchronous form, awaited:
 * - sending: `async_generate` of the ephemeral key pair (or, through the test seam,
 *   `async_from_secret` of the one derived from `ikmE`), `async_agree` with the recipient's key
 *   and, in auth modes, the sender's `async_agree`;
 * - receiving: `async_agree` with the encapsulated key and, in auth modes, with the sender's key;
 * - then RFC 9180's `ExtractAndExpand` and key schedule inline (webcpp::hash's HKDF), and the
 *   AEAD's `async_from_key` (none for an export-only suite);
 * - the single-shot calls then seal or open one message on the context's core (`async_seal`,
 *   `async_open`);
 * - `derive_from_seed`: the secret key derived inline, then `async_from_secret`.
 *
 * What it checks before any step (a pre-shared key, a seed, an encapsulated key that is no
 * public key) completes, posted, with its error. A step's error completes the operation with it.
 * Every cancellation type of the handler's slot reaches the step in flight; one that arrives
 * between steps completes the operation with `operation_aborted` before the next step. It
 * completes once, with the empty value on an error (a single-shot call's output zeroed when the
 * message step started), and its state, every intermediate secret in it, is destroyed then.
 *
 * @tparam Suite The suite.
 * @tparam Operation An `hpke_operations` tag.
 * @tparam Executor The executor the completion is posted to.
 */
template <class Suite, class Operation, class Executor>
class hpke_async_chain {
public:
    /** The inputs. */
    using inputs_type = hpke_chain_inputs<Suite>;
    /** The state. */
    using state_type = hpke_chain_state<Suite>;

    /**
     * The operation of a call.
     *
     * @param completion_executor The executor the completion is posted to.
     * @param call_inputs The call's inputs.
     */
    hpke_async_chain(Executor completion_executor, inputs_type&& call_inputs) noexcept
        : executor_(std::move(completion_executor)), inputs_(std::move(call_inputs)) {}

    /** The initiation: the checks, the state, the first step. */
    template <class Self>
    void operator()(Self& self) {
        secure::timing_guard const timing_scope;
        self.reset_cancellation_state(webcpp::asio::enable_total_cancellation());
        auto const checked = checked_inputs();
        if (!checked) {
            refuse(self, checked.error());
            return;
        }
        state_type& state =
            storage_.make(webcpp::asio::get_associated_allocator(self), std::move(inputs_));
        if constexpr (std::is_same_v<Operation, hpke_operations::derive_from_seed>) {
            start_import(self, state);
        } else if constexpr (sending) {
            if (state.inputs.seed.has_value()) {
                start_import(self, state);
            } else {
                step_ = step::keypair;
                Executor const completion_executor = executor_;
                auto step_call = [&](Self&& owned) {
                    keypair_type::async_generate(completion_executor, std::move(owned));
                };
                start_composed_step(std::move(self), step_call);
            }
        } else {
            auto const prepared = prepare_receiving(state);
            if (!prepared) {
                refuse(self, prepared.error());
                return;
            }
            step_ = step::first_agreement;
            Executor const completion_executor = executor_;
            auto step_call = [&](Self&& owned) {
                state.inputs.recipient_keypair->async_agree(
                    completion_executor, *state.ephemeral_public_key, std::move(owned));
            };
            start_composed_step(std::move(self), step_call);
        }
    }

    /** A refusal posted at the initiation, or the single-shot open's message. */
    template <class Self>
    void operator()(Self& self, boost::system::error_code code) {
        if constexpr (std::is_same_v<Operation, hpke_operations::open_single_shot>) {
            if (step_ == step::message) {
                secure::timing_guard const timing_scope;
                if (!code && self.cancelled() != webcpp::asio::cancellation_type::none) {
                    code = webcpp::asio::error::operation_aborted;
                }
                auto& state = *storage_;
                state.core.end_async_open(code, state.inputs.message_output);
                finish(self, code);
                return;
            }
        }
        fail(self, code);
    }

    /** A step's completion with its value. */
    /**
     * A step's completion with its value. A cancellation that arrived since the step started, which
     * the step's backend may have ignored (a native AEAD's posted `async_from_key`), ends the
     * operation here, whatever the step: one that arrives between steps completes it with
     * `operation_aborted`.
     */
    template <class Self, class Value>
    void operator()(Self& self, boost::system::error_code code, Value&& value) {
        secure::timing_guard const timing_scope;
        if (!code && self.cancelled() != webcpp::asio::cancellation_type::none) {
            code = webcpp::asio::error::operation_aborted;
        }
        if (code) {
            // The step's value (an agreement, an AEAD with the schedule's key, a key pair),
            // consumed and destroyed, its source wiped or released, before the handler runs.
            static_cast<void>(consume(std::forward<Value>(value)));
            fail(self, code);
            return;
        }
        if constexpr (std::is_same_v<Operation, hpke_operations::derive_from_seed>) {
            // The derived key pair is the operation's value.
            finish(self, code, std::forward<Value>(value));
        } else {
            on_step(self, *storage_, std::forward<Value>(value));
        }
    }

private:
    /** A step's value, on the operations other than `derive_from_seed`: the next step or the end.
     */
    template <class Self, class Value>
    void on_step(Self& self, state_type& state, Value&& value) {
        using step_value = std::remove_cvref_t<Value>;
        if constexpr (std::is_same_v<step_value, keypair_type>) {
            state.keypair.emplace(std::forward<Value>(value));
            on_ephemeral(self, state);
        } else if constexpr (std::is_same_v<step_value, agreement_type>) {
            record_agreement(state, std::forward<Value>(value));
            on_agreement(self, state);
        } else if constexpr (std::is_same_v<step_value, aead_type>) {
            state.core = hpke_context_core<Suite>::from_schedule(*state.schedule,
                                                                 std::forward<Value>(value));
            on_keyed(self, state);
        } else {
            // The single-shot seal's tag.
            state.core.end_async_seal(
                boost::system::error_code{},
                std::span<std::uint8_t const>(value.data(), aead_type::tag_size),
                state.inputs.message_output);
            auto encapsulated_key = state.encapsulated_key;
            finish(self, boost::system::error_code{}, std::move(encapsulated_key));
        }
    }

    enum class step : std::uint8_t {
        start,
        keypair,
        first_agreement,
        second_agreement,
        aead,
        message,
    };

    using keypair_type = Suite::recipient_keypair_type;
    using public_key_type = Suite::public_key_type;
    using key_encapsulation = Suite::key_encapsulation_type;
    using setup = hpke_setup<Suite>;
    using dhkem = setup::dhkem;
    using aead_type = hpke_aead_of<Suite>::type;
    using agreement_type = secure::secret<dhkem::agreement_size>;
    using value_type = hpke_chain_signature<Suite, Operation>::value_type;
    static constexpr bool sending = std::is_same_v<Operation, hpke_operations::begin_sending> ||
                                    std::is_same_v<Operation, hpke_operations::seal_single_shot>;
    static constexpr bool sealing =
        public_key_encryption::hpke::sealing_cipher<typename Suite::cipher_type>;

    /** The checks before any step: the pre-shared key's bounds, the seed's length. */
    [[nodiscard]] boost::system::result<void> checked_inputs() const noexcept {
        if (inputs_.seed.has_value() && inputs_.seed->size() < key_encapsulation::secret_key_size) {
            return error::invalid_input_size;
        }
        return setup::checked(inputs_.pre_shared_key.has_value() ? &*inputs_.pre_shared_key
                                                                 : nullptr);
    }

    /** Completes, posted, with a refusal at the initiation: never inside the initiating call. */
    template <class Self>
    void refuse(Self& self, boost::system::error_code code) {
        Executor const completion_executor = executor_;
        step_ = step::start;
        webcpp::asio::post(completion_executor, webcpp::asio::append(std::move(self), code));
    }

    /** Completes with an error and the empty value; an output the message step started zeroed. */
    template <class Self>
    void fail(Self& self, boost::system::error_code code) {
        if constexpr (sealing) {
            if (step_ == step::message) {
                if constexpr (std::is_same_v<Operation, hpke_operations::seal_single_shot>) {
                    (*storage_).core.end_async_seal(code, {}, (*storage_).inputs.message_output);
                } else if constexpr (std::is_same_v<Operation, hpke_operations::open_single_shot>) {
                    (*storage_).core.end_async_open(code, (*storage_).inputs.message_output);
                }
            }
        }
        if constexpr (std::is_void_v<value_type>) {
            finish(self, code);
        } else {
            finish(self, code, async_access::empty<value_type>());
        }
    }

    /**
     * Completes: the state destroyed, its secrets wiped, and freed first, then the handler run
     * with `values`, which own nothing of the state.
     */
    template <class Self, class... Values>
    void finish(Self& self, boost::system::error_code code, Values&&... values) {
        storage_.reset();
        self.complete(code, std::forward<Values>(values)...);
    }

    /** The seed's secret key derived inline, then imported (`derive_from_seed`, the test seam). */
    template <class Self>
    void start_import(Self& self, state_type& state) {
        if constexpr (!imports_secret_keys_v<typename hpke_backends_t<Suite>::key_backend>) {
            // Unreachable: derive_from_seed and the test seam refuse such a backend at compile
            // time, and only they give a seed.
            refuse(self, crypto::error::invalid_state);
        } else {
            start_derived_import(self, state);
        }
    }

    /** `start_import` on a key backend that takes a secret key. */
    template <class Self>
    void start_derived_import(Self& self, state_type& state) {
        auto derived = hpke_derived_secret<key_encapsulation>(*state.inputs.seed);
        if (!derived) {
            refuse(self, derived.error());
            return;
        }
        state.derived_secret = std::move(derived).unsafe_value();
        step_ = step::keypair;
        Executor const completion_executor = executor_;
        auto step_call = [&](Self&& owned) {
            keypair_type::async_from_secret(completion_executor, state.derived_secret.bytes(),
                                            std::move(owned));
        };
        start_composed_step(std::move(self), step_call);
    }

    /** RFC 9180's `Encap` with the ephemeral key pair: `enc`, `kem_context`, the agreement. */
    template <class Self>
    void on_ephemeral(Self& self, state_type& state) {
        auto const ephemeral_public_key = state.keypair->public_key();
        if (!ephemeral_public_key) {
            fail(self, ephemeral_public_key.error());
            return;
        }
        auto const encapsulated_bytes = hpke_serialized(ephemeral_public_key.unsafe_value());
        auto const made_key = Suite::encapsulated_key_type::from_bytes(encapsulated_bytes);
        if (!made_key) {
            fail(self, made_key.error());
            return;
        }
        state.encapsulated_key = made_key.unsafe_value();
        state.add_context(encapsulated_bytes);
        state.add_context(hpke_serialized(*state.inputs.recipient_public_key));
        if (state.inputs.sender_keypair != nullptr) {
            auto const sender_public_key = state.inputs.sender_keypair->public_key();
            if (!sender_public_key) {
                fail(self, sender_public_key.error());
                return;
            }
            state.add_context(hpke_serialized(sender_public_key.unsafe_value()));
        }
        step_ = step::first_agreement;
        Executor const completion_executor = executor_;
        auto step_call = [&](Self&& owned) {
            state.keypair->async_agree(completion_executor, *state.inputs.recipient_public_key,
                                       std::move(owned));
        };
        start_composed_step(std::move(self), step_call);
    }

    /** RFC 9180's `Decap`'s inputs: `pkE` from `enc`, `kem_context`. */
    [[nodiscard]] static boost::system::result<void> prepare_receiving(state_type& state) noexcept {
        auto const& encapsulated = *state.inputs.encapsulated_key;
        auto ephemeral_public_key = public_key_type::from_bytes(encapsulated.bytes());
        if (!ephemeral_public_key) {
            return ephemeral_public_key.error();
        }
        state.ephemeral_public_key.emplace(ephemeral_public_key.unsafe_value());
        auto const recipient_public_key = state.inputs.recipient_keypair->public_key();
        if (!recipient_public_key) {
            return recipient_public_key.error();
        }
        state.add_context(encapsulated.bytes());
        state.add_context(hpke_serialized(recipient_public_key.unsafe_value()));
        if (state.inputs.sender_public_key.has_value()) {
            state.add_context(hpke_serialized(*state.inputs.sender_public_key));
        }
        return {};
    }

    /**
     * Records a step's agreement in the state; the step's value, consumed, is wiped when this
     * returns.
     */
    template <class Agreement>
    static void record_agreement(state_type& state, Agreement&& agreement) noexcept {
        agreement_type const consumed = consume(std::forward<Agreement>(agreement));
        std::ranges::copy(consumed.bytes(), state.agreements.writable().begin() +
                                                static_cast<std::ptrdiff_t>(state.agreement_count *
                                                                            dhkem::agreement_size));
        ++state.agreement_count;
    }

    /**
     * A step's value taken, its source wiped or released by the move: every step gives its value
     * as an rvalue, which a step that gave a copy would defeat.
     */
    template <class Value>
    [[nodiscard]] static std::remove_cvref_t<Value> consume(Value&& value) noexcept {
        static_assert(
            !std::is_lvalue_reference_v<Value> && !std::is_const_v<std::remove_reference_t<Value>>,
            "a composed step's value is consumed as an rvalue, so that its source is "
            "wiped by the move");
        return std::forward<Value>(value);
    }

    /** After an agreement: the second of an auth mode, or the key schedule. */
    template <class Self>
    void on_agreement(Self& self, state_type& state) {
        if (state.agreement_count == 1 && state.inputs.authenticated()) {
            step_ = step::second_agreement;
            Executor const completion_executor = executor_;
            if constexpr (sending) {
                auto step_call = [&](Self&& owned) {
                    state.inputs.sender_keypair->async_agree(
                        completion_executor, *state.inputs.recipient_public_key, std::move(owned));
                };
                start_composed_step(std::move(self), step_call);
            } else {
                auto step_call = [&](Self&& owned) {
                    state.inputs.recipient_keypair->async_agree(
                        completion_executor, *state.inputs.sender_public_key, std::move(owned));
                };
                start_composed_step(std::move(self), step_call);
            }
            return;
        }
        on_agreed(self, state);
    }

    /**
     * `ExtractAndExpand` of the agreements and the key schedule, into `state.schedule`: the shared
     * secret and the schedule's result are this frame's alone, wiped when it returns.
     */
    [[nodiscard]] static boost::system::result<void> key_schedule(state_type& state) noexcept {
        auto const shared_secret = dhkem::extract_and_expand(
            state.agreements.bytes().first(state.agreement_count * dhkem::agreement_size),
            std::span<std::uint8_t const>(state.kem_context).first(state.kem_context_size));
        if (!shared_secret) {
            return shared_secret.error();
        }
        auto const& shared = state.inputs.pre_shared_key;
        auto schedule = hpke_key_schedule<Suite>(
            setup::mode_of(shared.has_value(), state.inputs.authenticated()),
            shared_secret.unsafe_value().bytes(), state.inputs.application_info,
            shared.has_value() ? shared->key : std::span<std::uint8_t const>{},
            shared.has_value() ? shared->id : std::span<std::uint8_t const>{});
        if (!schedule) {
            return schedule.error();
        }
        state.schedule.emplace(std::move(schedule).unsafe_value());
        return {};
    }

    /** `ExtractAndExpand` and the key schedule inline, then the AEAD's `async_from_key`. */
    template <class Self>
    void on_agreed(Self& self, state_type& state) {
        // The shared secret and the schedule's result live in key_schedule's frame alone, wiped
        // when it returns: nothing of them is alive when the handler runs.
        auto const scheduled = key_schedule(state);
        if (!scheduled) {
            fail(self, scheduled.error());
            return;
        }
        if constexpr (sealing) {
            step_ = step::aead;
            Executor const completion_executor = executor_;
            auto step_call = [&](Self&& owned) {
                aead_type::async_from_key(completion_executor,
                                          state.schedule->aead_material.key.bytes(),
                                          std::move(owned));
            };
            start_composed_step(std::move(self), step_call);
        } else {
            auto core = hpke_context_core<Suite>::from_schedule(*state.schedule);
            if (!core) {
                fail(self, core.error());
                return;
            }
            state.core = std::move(core).unsafe_value();
            on_keyed(self, state);
        }
    }

    /** The context's core keyed: the context, or the single-shot call's message. */
    template <class Self>
    void on_keyed(Self& self, state_type& state) {
        if constexpr (std::is_same_v<Operation, hpke_operations::begin_sending>) {
            auto made =
                hpke_access::made_sender<Suite>(std::move(state.core), state.encapsulated_key);
            finish(self, boost::system::error_code{}, std::move(made).unsafe_value());
        } else if constexpr (std::is_same_v<Operation, hpke_operations::begin_receiving>) {
            auto made = hpke_access::made_recipient<Suite>(std::move(state.core));
            finish(self, boost::system::error_code{}, std::move(made).unsafe_value());
        } else if constexpr (std::is_same_v<Operation, hpke_operations::seal_single_shot>) {
            auto const prepared = state.core.begin_async_seal(state.inputs.message_input,
                                                              state.inputs.message_output);
            if (!prepared) {
                fail(self, prepared.error());
                return;
            }
            step_ = step::message;
            Executor const completion_executor = executor_;
            auto step_call = [&](Self&& owned) {
                state.core.aead().async_seal(completion_executor, state.core.pending_nonce(),
                                             state.inputs.associated_data, prepared.unsafe_value(),
                                             std::move(owned));
            };
            start_composed_step(std::move(self), step_call);
        } else if constexpr (std::is_same_v<Operation, hpke_operations::open_single_shot>) {
            auto const prepared = state.core.begin_async_open(state.inputs.message_input,
                                                              state.inputs.message_output);
            if (!prepared) {
                fail(self, prepared.error());
                return;
            }
            step_ = step::message;
            Executor const completion_executor = executor_;
            auto step_call = [&](Self&& owned) {
                state.core.aead().async_open(completion_executor, state.core.pending_nonce(),
                                             state.inputs.associated_data, prepared.unsafe_value(),
                                             state.inputs.message_input.last(aead_type::tag_size),
                                             std::move(owned));
            };
            start_composed_step(std::move(self), step_call);
        }
    }

    Executor executor_;
    inputs_type inputs_;
    hpke_chain_storage<state_type> storage_;
    step step_ = step::start;
};

/**
 * Initiates an HPKE composed operation on a call whose arguments end with the completion token.
 *
 * @tparam Suite The suite.
 * @tparam Operation An `hpke_operations` tag, not `derive_from_seed`.
 * @param completion_executor The executor the completion is posted to.
 * @param arguments_then_token The call's arguments, then the completion token.
 * @return What the completion token's `async_result` gives.
 */
template <class Suite, class Operation, class Executor, class... Arguments>
auto hpke_compose(Executor const& completion_executor, Arguments&&... arguments_then_token) {
    static_assert(!std::is_same_v<Operation, hpke_operations::derive_from_seed>,
                  "derive_from_seed's inputs are its seed alone: hpke_launch takes them");
    constexpr std::size_t argument_count = sizeof...(Arguments);
    auto forwarded = std::forward_as_tuple(std::forward<Arguments>(arguments_then_token)...);
    auto& completion_token = std::get<argument_count - 1>(forwarded);
    return [&]<std::size_t... Index>(std::index_sequence<Index...>) {
        return hpke_launch<Suite, Operation>(
            completion_executor, completion_token,
            hpke_inputs_of<Suite, Operation>(std::get<Index>(forwarded)...));
    }(std::make_index_sequence<argument_count - 1>{});
}

/**
 * Launches an HPKE composed operation on its inputs.
 *
 * @tparam Suite The suite.
 * @tparam Operation An `hpke_operations` tag.
 * @param completion_executor The executor the completion is posted to.
 * @param completion_token The completion token.
 * @param call_inputs The inputs.
 * @return What the completion token's `async_result` gives.
 */
template <class Suite, class Operation, class Executor, class CompletionToken>
auto hpke_launch(Executor const& completion_executor, CompletionToken& completion_token,
                 hpke_chain_inputs<Suite>&& call_inputs) {
    return webcpp::asio::async_compose<CompletionToken,
                                       typename hpke_chain_signature<Suite, Operation>::type>(
        hpke_async_chain<Suite, Operation, Executor>(completion_executor, std::move(call_inputs)),
        completion_token, completion_executor);
}

/**
 * The asynchronous message of a context on an AEAD that completes by itself: the core's first
 * half (`begin_async_seal` or `begin_async_open`, whose refusal completes, posted), the AEAD's
 * `async_seal` or `async_open` with the core's nonce, then the core's second half, which
 * increments the sequence number or zeroes the output.
 *
 * @tparam Core The context's core.
 * @tparam Seals Whether it seals.
 * @tparam Executor The executor the completion is posted to.
 */
template <class Core, bool Seals, class Executor>
class hpke_context_message {
public:
    /**
     * The message of a call.
     *
     * @param completion_executor The executor. @param context_core The context's core, the
     * caller's until the completion. @param associated_data `aad`. @param message_input The
     * plaintext or the ciphertext. @param message_output The ciphertext or the plaintext.
     */
    hpke_context_message(Executor completion_executor, Core& context_core,
                         std::span<std::uint8_t const> associated_data,
                         std::span<std::uint8_t const> message_input,
                         std::span<std::uint8_t> message_output) noexcept
        : executor_(std::move(completion_executor)),
          core_(&context_core),
          associated_data_(associated_data),
          input_(message_input),
          output_(message_output) {}

    /** The initiation: the first half, then the AEAD's step. */
    template <class Self>
    void operator()(Self& self) {
        secure::timing_guard const timing_scope;
        self.reset_cancellation_state(webcpp::asio::enable_total_cancellation());
        Executor const completion_executor = executor_;
        auto const prepared = Seals ? core_->begin_async_seal(input_, output_)
                                    : core_->begin_async_open(input_, output_);
        if (!prepared) {
            webcpp::asio::post(completion_executor,
                               webcpp::asio::append(std::move(self), prepared.error()));
            return;
        }
        started_ = true;
        if constexpr (Seals) {
            auto step_call = [&](Self&& owned) {
                core_->aead().async_seal(completion_executor, core_->pending_nonce(),
                                         associated_data_, prepared.unsafe_value(),
                                         std::move(owned));
            };
            start_composed_step(std::move(self), step_call);
        } else {
            auto step_call = [&](Self&& owned) {
                core_->aead().async_open(completion_executor, core_->pending_nonce(),
                                         associated_data_, prepared.unsafe_value(),
                                         input_.last(Core::cipher_type::tag_size),
                                         std::move(owned));
            };
            start_composed_step(std::move(self), step_call);
        }
    }

    /** A posted refusal, or the open's completion. */
    template <class Self>
    void operator()(Self& self, boost::system::error_code code) {
        if constexpr (!Seals) {
            if (started_) {
                core_->end_async_open(code, output_);
            }
        }
        self.complete(code);
    }

    /** The seal's completion with its tag. */
    template <class Self, class Tag>
    void operator()(Self& self, boost::system::error_code code, Tag const& tag) {
        core_->end_async_seal(code, std::span<std::uint8_t const>(tag.data(), tag.size()), output_);
        self.complete(code);
    }

private:
    Executor executor_;
    Core* core_;
    std::span<std::uint8_t const> associated_data_;
    std::span<std::uint8_t const> input_;
    std::span<std::uint8_t> output_;
    bool started_ = false;
};

/**
 * Launches a context's asynchronous message on an AEAD that completes by itself.
 *
 * @tparam Seals Whether it seals.
 * @param completion_executor The executor. @param context_core The context's core.
 * @param associated_data `aad`. @param message_input The input. @param message_output The output.
 * @param completion_token The completion token, `void(error_code)`.
 * @return What the completion token's `async_result` gives.
 */
template <bool Seals, class Executor, class Core, class CompletionToken>
auto hpke_context_launch(Executor const& completion_executor, Core& context_core,
                         std::span<std::uint8_t const> associated_data,
                         std::span<std::uint8_t const> message_input,
                         std::span<std::uint8_t> message_output,
                         CompletionToken& completion_token) {
    return webcpp::asio::async_compose<CompletionToken, void(boost::system::error_code)>(
        hpke_context_message<Core, Seals, Executor>(completion_executor, context_core,
                                                    associated_data, message_input, message_output),
        completion_token, completion_executor);
}

/**
 * What an HPKE asynchronous call keeps of one argument until it runs the synchronous call: a
 * view of bytes as a view (writable where the argument is), a key, an encapsulated key or a
 * pre-shared key's views by value, and a key pair, which cannot be copied, by reference; each is
 * the caller's until the completion.
 *
 * @param argument The argument.
 * @return What is kept.
 */
template <class Argument>
[[nodiscard]] auto hpke_kept(Argument& argument) noexcept {
    using argument_type = std::remove_cv_t<Argument>;
    if constexpr (!std::is_const_v<Argument> &&
                  std::is_convertible_v<Argument&, std::span<std::uint8_t>>) {
        return std::span<std::uint8_t>(argument);
    } else if constexpr (std::is_convertible_v<Argument&, std::span<std::uint8_t const>>) {
        return std::span<std::uint8_t const>(argument);
    } else if constexpr (std::is_nothrow_copy_constructible_v<argument_type>) {
        return argument_type(argument);
    } else {
        return std::cref(argument);
    }
}

/**
 * A kept argument as the synchronous call takes it: a copy of the view or value.
 *
 * @param kept_argument The kept argument.
 * @return A copy.
 */
template <class Kept>
[[nodiscard]] Kept hpke_unwrapped(Kept const& kept_argument) noexcept {
    return kept_argument;
}

/**
 * A kept key pair as the synchronous call takes it: the object its reference refers to.
 *
 * @param kept_argument The kept reference.
 * @return The object.
 */
template <class Referred>
[[nodiscard]] Referred& hpke_unwrapped(
    std::reference_wrapper<Referred> const& kept_argument) noexcept {
    return kept_argument.get();
}

/**
 * Initiates an HPKE call whose arguments end with the completion token (design D8): the
 * arguments before it kept (`hpke_kept`), then `synchronous_call` run on them when the operation
 * is initiated and its result posted to `completion_executor`, as every cheap function's.
 *
 * @param completion_executor The executor the completion is posted to.
 * @param synchronous_call The synchronous call, taking the kept arguments.
 * @param arguments_then_token The synchronous call's arguments, then the completion token.
 * @return What the completion token's `async_result` gives.
 */
template <class Executor, class Call, class... Arguments>
auto hpke_complete(Executor const& completion_executor, Call synchronous_call,
                   Arguments&&... arguments_then_token) {
    constexpr std::size_t argument_count = sizeof...(Arguments);
    static_assert(argument_count >= 1,
                  "webcpp::crypto: an asynchronous HPKE call takes its completion token last.");
    auto forwarded = std::forward_as_tuple(std::forward<Arguments>(arguments_then_token)...);
    auto& completion_token = std::get<argument_count - 1>(forwarded);
    return [&]<std::size_t... Index>(std::index_sequence<Index...>) {
        // Not make_tuple, which would turn a key pair's std::reference_wrapper into a reference.
        std::tuple<decltype(hpke_kept(std::get<Index>(forwarded)))...> kept{
            hpke_kept(std::get<Index>(forwarded))...};
        return complete_by_post(
            completion_executor, completion_token,
            [kept = std::move(kept), synchronous_call]() mutable noexcept {
                return std::apply(
                    [&synchronous_call](auto const&... kept_arguments) noexcept {
                        return synchronous_call(hpke_unwrapped(kept_arguments)...);
                    },
                    kept);
            });
    }(std::make_index_sequence<argument_count - 1>{});
}

}  // namespace detail

namespace public_key_encryption::hpke {

/**
 * Sets up a sender of `Suite`, asynchronously: the free form of `Suite::async_begin_sending`,
 * which it calls with the same arguments.
 *
 * @tparam Suite An `hpke::suite`.
 * @tparam Executor The executor's type, an Asio executor.
 * @tparam Arguments One of `Suite::begin_sending`'s four argument lists, then the completion
 * token's type.
 * @param completion_executor The executor the completion is posted to.
 * @param arguments_then_token `begin_sending`'s arguments, then the completion token, of
 * signature `void(boost::system::error_code, Suite::sender_context_type)`.
 * @return What the completion token's `async_result` gives.
 */
template <class Suite, class Executor, class... Arguments>
    requires detail::is_hpke_suite_v<Suite>
auto async_begin_sending(Executor const& completion_executor, Arguments&&... arguments_then_token) {
    secure::timing_guard const timing_scope;
    return Suite::async_begin_sending(completion_executor,
                                      std::forward<Arguments>(arguments_then_token)...);
}

/**
 * Sets up a recipient of `Suite`, asynchronously: the free form of
 * `Suite::async_begin_receiving`.
 *
 * @tparam Suite An `hpke::suite`.
 * @tparam Executor The executor's type, an Asio executor.
 * @tparam Arguments One of `Suite::begin_receiving`'s four argument lists, then the completion
 * token's type.
 * @param completion_executor The executor the completion is posted to.
 * @param arguments_then_token `begin_receiving`'s arguments, then the completion token, of
 * signature `void(boost::system::error_code, Suite::recipient_context_type)`.
 * @return What the completion token's `async_result` gives.
 */
template <class Suite, class Executor, class... Arguments>
    requires detail::is_hpke_suite_v<Suite>
auto async_begin_receiving(Executor const& completion_executor,
                           Arguments&&... arguments_then_token) {
    secure::timing_guard const timing_scope;
    return Suite::async_begin_receiving(completion_executor,
                                        std::forward<Arguments>(arguments_then_token)...);
}

/**
 * Seals one message to a public key with `Suite`, asynchronously: the free form of the
 * single-shot `Suite::async_seal`.
 *
 * @tparam Suite An `hpke::suite` that seals.
 * @tparam Executor The executor's type, an Asio executor.
 * @tparam Arguments One of `Suite::seal`'s four argument lists, then the completion token's type.
 * @param completion_executor The executor the completion is posted to.
 * @param arguments_then_token `seal`'s arguments, then the completion token, of signature
 * `void(boost::system::error_code, Suite::encapsulated_key_type)`.
 * @return What the completion token's `async_result` gives.
 */
template <class Suite, class Executor, class... Arguments>
    requires detail::is_hpke_suite_v<Suite>
auto async_seal(Executor const& completion_executor, Arguments&&... arguments_then_token) {
    secure::timing_guard const timing_scope;
    return Suite::async_seal(completion_executor, std::forward<Arguments>(arguments_then_token)...);
}

/**
 * Opens one message with `Suite`, asynchronously: the free form of the single-shot
 * `Suite::async_open`.
 *
 * @tparam Suite An `hpke::suite` that seals.
 * @tparam Executor The executor's type, an Asio executor.
 * @tparam Arguments One of `Suite::open`'s four argument lists, then the completion token's type.
 * @param completion_executor The executor the completion is posted to.
 * @param arguments_then_token `open`'s arguments, then the completion token, of signature
 * `void(boost::system::error_code)`.
 * @return What the completion token's `async_result` gives.
 */
template <class Suite, class Executor, class... Arguments>
    requires detail::is_hpke_suite_v<Suite>
auto async_open(Executor const& completion_executor, Arguments&&... arguments_then_token) {
    secure::timing_guard const timing_scope;
    return Suite::async_open(completion_executor, std::forward<Arguments>(arguments_then_token)...);
}

/**
 * Seals the next message on a sender's context, asynchronously: the free form of
 * `sender.async_seal`, which it calls with the arguments after `sender`.
 *
 * @tparam Executor The executor's type, an Asio executor.
 * @tparam Suite The context's suite, deduced.
 * @tparam CompletionToken Any completion token for the signature `void(boost::system::error_code)`.
 * @param completion_executor The executor the completion is posted to.
 * @param sender The sender's context, the caller's until the completion.
 * @param associated_data Authenticated, not encrypted.
 * @param plaintext The message.
 * @param ciphertext `plaintext.size() + Suite::tag_size` bytes.
 * @param completion_token The completion token, of signature `void(boost::system::error_code)`.
 * @return What the completion token's `async_result` gives.
 */
template <class Executor, class Suite, class CompletionToken>
auto async_seal(Executor const& completion_executor, sender_context<Suite>& sender,
                std::span<std::uint8_t const> associated_data,
                std::span<std::uint8_t const> plaintext, std::span<std::uint8_t> ciphertext,
                CompletionToken&& completion_token) {
    secure::timing_guard const timing_scope;
    return sender.async_seal(completion_executor, associated_data, plaintext, ciphertext,
                             std::forward<CompletionToken>(completion_token));
}

/**
 * Opens the next message on a recipient's context, asynchronously: the free form of
 * `recipient.async_open`, which it calls with the arguments after `recipient`.
 *
 * @tparam Executor The executor's type, an Asio executor.
 * @tparam Suite The context's suite, deduced.
 * @tparam CompletionToken Any completion token for the signature `void(boost::system::error_code)`.
 * @param completion_executor The executor the completion is posted to.
 * @param recipient The recipient's context, the caller's until the completion.
 * @param associated_data The associated data of the seal.
 * @param ciphertext The ciphertext then the tag.
 * @param plaintext `ciphertext.size() - Suite::tag_size` bytes.
 * @param completion_token The completion token, of signature `void(boost::system::error_code)`.
 * @return What the completion token's `async_result` gives.
 */
template <class Executor, class Suite, class CompletionToken>
auto async_open(Executor const& completion_executor, recipient_context<Suite>& recipient,
                std::span<std::uint8_t const> associated_data,
                std::span<std::uint8_t const> ciphertext, std::span<std::uint8_t> plaintext,
                CompletionToken&& completion_token) {
    secure::timing_guard const timing_scope;
    return recipient.async_open(completion_executor, associated_data, ciphertext, plaintext,
                                std::forward<CompletionToken>(completion_token));
}

/**
 * Derives a key pair of `Suite` from a seed, asynchronously: the free form of
 * `Suite::async_derive_from_seed`.
 *
 * @tparam Suite An `hpke::suite`.
 * @tparam Executor The executor's type, an Asio executor.
 * @tparam CompletionToken Any completion token for the signature `completion_token` states.
 * @param completion_executor The executor the completion is posted to.
 * @param seed The seed, the caller's until the completion.
 * @param completion_token The completion token, of signature
 * `void(boost::system::error_code, Suite::recipient_keypair_type)`.
 * @return What the completion token's `async_result` gives.
 */
template <class Suite, class Executor, class CompletionToken>
    requires detail::is_hpke_suite_v<Suite>
auto async_derive_from_seed(Executor const& completion_executor, std::span<std::uint8_t const> seed,
                            CompletionToken&& completion_token) {
    secure::timing_guard const timing_scope;
    return Suite::async_derive_from_seed(completion_executor, seed,
                                         std::forward<CompletionToken>(completion_token));
}

}  // namespace public_key_encryption::hpke

template <public_key_encryption::hpke::key_encapsulation_mechanism KeyEncapsulation,
          public_key_encryption::hpke::key_derivation_function KeyDerivation,
          public_key_encryption::hpke::suite_cipher Cipher, class Backend>
template <class Executor, class... Arguments>
auto public_key_encryption::hpke::suite<KeyEncapsulation, KeyDerivation, Cipher, Backend>::
    async_begin_sending(Executor const& completion_executor, Arguments&&... arguments_then_token) {
    secure::timing_guard const timing_scope;
    if constexpr (detail::hpke_composes_v<suite> &&
                  detail::hpke_takes_before_token<suite, detail::hpke_operations::begin_sending,
                                                  Arguments...>()) {
        return detail::hpke_compose<suite, detail::hpke_operations::begin_sending>(
            completion_executor, std::forward<Arguments>(arguments_then_token)...);
    } else {
        return detail::hpke_complete(
            completion_executor,
            [](auto const&... setup_arguments) noexcept {
                return suite::begin_sending(setup_arguments...);
            },
            std::forward<Arguments>(arguments_then_token)...);
    }
}

template <public_key_encryption::hpke::key_encapsulation_mechanism KeyEncapsulation,
          public_key_encryption::hpke::key_derivation_function KeyDerivation,
          public_key_encryption::hpke::suite_cipher Cipher, class Backend>
template <class Executor, class... Arguments>
auto public_key_encryption::hpke::suite<KeyEncapsulation, KeyDerivation, Cipher, Backend>::
    async_begin_receiving(Executor const& completion_executor,
                          Arguments&&... arguments_then_token) {
    secure::timing_guard const timing_scope;
    if constexpr (detail::hpke_composes_v<suite> &&
                  detail::hpke_takes_before_token<suite, detail::hpke_operations::begin_receiving,
                                                  Arguments...>()) {
        return detail::hpke_compose<suite, detail::hpke_operations::begin_receiving>(
            completion_executor, std::forward<Arguments>(arguments_then_token)...);
    } else {
        return detail::hpke_complete(
            completion_executor,
            [](auto const&... setup_arguments) noexcept {
                return suite::begin_receiving(setup_arguments...);
            },
            std::forward<Arguments>(arguments_then_token)...);
    }
}

template <public_key_encryption::hpke::key_encapsulation_mechanism KeyEncapsulation,
          public_key_encryption::hpke::key_derivation_function KeyDerivation,
          public_key_encryption::hpke::suite_cipher Cipher, class Backend>
template <class Executor, class... Arguments>
auto public_key_encryption::hpke::suite<KeyEncapsulation, KeyDerivation, Cipher,
                                        Backend>::async_seal(Executor const& completion_executor,
                                                             Arguments&&... arguments_then_token) {
    secure::timing_guard const timing_scope;
    if constexpr (detail::hpke_composes_v<suite> &&
                  detail::hpke_takes_before_token<suite, detail::hpke_operations::seal_single_shot,
                                                  Arguments...>()) {
        return detail::hpke_compose<suite, detail::hpke_operations::seal_single_shot>(
            completion_executor, std::forward<Arguments>(arguments_then_token)...);
    } else {
        return detail::hpke_complete(
            completion_executor,
            [](auto const&... seal_arguments) noexcept { return suite::seal(seal_arguments...); },
            std::forward<Arguments>(arguments_then_token)...);
    }
}

template <public_key_encryption::hpke::key_encapsulation_mechanism KeyEncapsulation,
          public_key_encryption::hpke::key_derivation_function KeyDerivation,
          public_key_encryption::hpke::suite_cipher Cipher, class Backend>
template <class Executor, class... Arguments>
auto public_key_encryption::hpke::suite<KeyEncapsulation, KeyDerivation, Cipher,
                                        Backend>::async_open(Executor const& completion_executor,
                                                             Arguments&&... arguments_then_token) {
    secure::timing_guard const timing_scope;
    if constexpr (detail::hpke_composes_v<suite> &&
                  detail::hpke_takes_before_token<suite, detail::hpke_operations::open_single_shot,
                                                  Arguments...>()) {
        return detail::hpke_compose<suite, detail::hpke_operations::open_single_shot>(
            completion_executor, std::forward<Arguments>(arguments_then_token)...);
    } else {
        return detail::hpke_complete(
            completion_executor,
            [](auto const&... open_arguments) noexcept { return suite::open(open_arguments...); },
            std::forward<Arguments>(arguments_then_token)...);
    }
}

template <public_key_encryption::hpke::key_encapsulation_mechanism KeyEncapsulation,
          public_key_encryption::hpke::key_derivation_function KeyDerivation,
          public_key_encryption::hpke::suite_cipher Cipher, class Backend>
template <class Executor, class CompletionToken>
auto public_key_encryption::hpke::suite<KeyEncapsulation, KeyDerivation, Cipher, Backend>::
    async_derive_from_seed(Executor const& completion_executor, std::span<std::uint8_t const> seed,
                           CompletionToken&& completion_token) {
    secure::timing_guard const timing_scope;
    if constexpr (detail::hpke_composes_v<suite>) {
        static_assert(
            detail::imports_secret_keys_v<typename detail::hpke_backends_t<suite>::key_backend>,
            "webcpp::crypto: this backend keeps its keys: no secret key enters it "
            "(crypto::imports_secret_keys_v is false), so async_derive_from_seed is not "
            "available on it; make a key with async_generate.");
        detail::hpke_chain_inputs<suite> call_inputs;
        call_inputs.seed.emplace(seed);
        return detail::hpke_launch<suite, detail::hpke_operations::derive_from_seed>(
            completion_executor, completion_token, std::move(call_inputs));
    } else {
        return detail::complete_by_post(completion_executor, completion_token, [seed]() noexcept {
            return suite::derive_from_seed(seed);
        });
    }
}

template <class Suite>
template <class Executor, class CompletionToken>
auto public_key_encryption::hpke::sender_context<Suite>::async_seal(
    Executor const& completion_executor, std::span<std::uint8_t const> associated_data,
    std::span<std::uint8_t const> plaintext, std::span<std::uint8_t> ciphertext,
    CompletionToken&& completion_token) {
    secure::timing_guard const timing_scope;
    if constexpr (detail::hpke_cipher_completes_by_itself_v<Suite>) {
        return detail::hpke_context_launch<true>(completion_executor, core_, associated_data,
                                                 plaintext, ciphertext, completion_token);
    } else {
        return detail::complete_by_post(completion_executor, completion_token,
                                        [this, associated_data, plaintext, ciphertext]() noexcept {
                                            return seal(associated_data, plaintext, ciphertext);
                                        });
    }
}

template <class Suite>
template <class Executor, class CompletionToken>
auto public_key_encryption::hpke::recipient_context<Suite>::async_open(
    Executor const& completion_executor, std::span<std::uint8_t const> associated_data,
    std::span<std::uint8_t const> ciphertext, std::span<std::uint8_t> plaintext,
    CompletionToken&& completion_token) {
    secure::timing_guard const timing_scope;
    if constexpr (detail::hpke_cipher_completes_by_itself_v<Suite>) {
        return detail::hpke_context_launch<false>(completion_executor, core_, associated_data,
                                                  ciphertext, plaintext, completion_token);
    } else {
        return detail::complete_by_post(completion_executor, completion_token,
                                        [this, associated_data, ciphertext, plaintext]() noexcept {
                                            return open(associated_data, ciphertext, plaintext);
                                        });
    }
}

template <class Suite, class Executor, class CompletionToken>
auto detail::hpke_access::async_begin_sending_with_ephemeral_seed(
    Executor const& completion_executor, std::span<std::uint8_t const> ephemeral_seed,
    Suite::public_key_type const& recipient_public_key,
    std::span<std::uint8_t const> application_info,
    public_key_encryption::hpke::pre_shared_key const* pre_shared_key,
    Suite::sender_keypair_type const* sender_keypair, CompletionToken&& completion_token) {
    secure::timing_guard const timing_scope;
    if constexpr (detail::hpke_composes_v<Suite>) {
        static_assert(imports_secret_keys_v<typename hpke_backends_t<Suite>::key_backend>,
                      "webcpp::crypto: this backend keeps its keys: the test seam's ephemeral seed "
                      "cannot enter it.");
        auto call_inputs =
            detail::hpke_chain_inputs<Suite>::sending(recipient_public_key, application_info);
        if (pre_shared_key != nullptr) {
            call_inputs.pre_shared_key.emplace(*pre_shared_key);
        }
        call_inputs.sender_keypair = sender_keypair;
        call_inputs.seed.emplace(ephemeral_seed);
        return detail::hpke_launch<Suite, detail::hpke_operations::begin_sending>(
            completion_executor, completion_token, std::move(call_inputs));
    } else {
        return detail::complete_by_post(completion_executor, completion_token,
                                        [=, &recipient_public_key]() noexcept {
                                            return begin_sending_with_ephemeral_seed<Suite>(
                                                ephemeral_seed, recipient_public_key,
                                                application_info, pre_shared_key, sender_keypair);
                                        });
    }
}

}  // namespace webcpp::crypto

#endif  // WEBCPP_CRYPTO_ASYNC_HPP
