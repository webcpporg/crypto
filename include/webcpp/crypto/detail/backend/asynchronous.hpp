// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

#ifndef WEBCPP_CRYPTO_DETAIL_BACKEND_ASYNCHRONOUS_HPP
#define WEBCPP_CRYPTO_DETAIL_BACKEND_ASYNCHRONOUS_HPP

#include <cstdint>
#include <span>
#include <utility>

/**
 * The asynchronous capabilities (design D4, D6): the static members of a backend's
 * `detail::async_engine<Backend>` that `async.hpp` calls, in the shape it documents: the executor
 * the completion is posted to first, the public function's other arguments, the completion token
 * last, forwarded. The concepts take the executor and token types as parameters, so that they
 * hold for any executor and token the program gives; what an engine returns is the token's
 * `async_result`, which the concepts do not constrain. The completion signatures are the public
 * functions', checked where the public functions are tested.
 */
namespace webcpp::crypto::detail::backend {

/** `from_secret<Keypair>(executor, secret, token)`: a key pair from its secret bytes. */
template <class Engine, class Keypair, class Executor, class Token>
concept async_import = requires(Executor completion_executor,
                                std::span<std::uint8_t const> secret_bytes, Token&& token) {
    Engine::template from_secret<Keypair>(completion_executor, secret_bytes,
                                          std::forward<Token>(token));
};

/** `from_key<Cipher>(executor, key, token)`: a cipher from its key. */
template <class Engine, class Cipher, class Executor, class Token>
concept async_from_key = requires(Executor completion_executor,
                                  std::span<std::uint8_t const> key_bytes, Token&& token) {
    Engine::template from_key<Cipher>(completion_executor, key_bytes, std::forward<Token>(token));
};

/** `generate<Keypair>(executor, token)`: a key pair the backend draws. */
template <class Engine, class Keypair, class Executor, class Token>
concept async_generate = requires(Executor completion_executor, Token&& token) {
    Engine::template generate<Keypair>(completion_executor, std::forward<Token>(token));
};

/** `seal(executor, aead, nonce, associated_data, data, token)`. */
template <class Engine, class Aead, class Executor, class Token>
concept async_seal =
    requires(Executor completion_executor, Aead& aead, std::span<std::uint8_t const> nonce_bytes,
             std::span<std::uint8_t const> associated_data_bytes,
             std::span<std::uint8_t> data_bytes, Token&& token) {
        Engine::seal(completion_executor, aead, nonce_bytes, associated_data_bytes, data_bytes,
                     std::forward<Token>(token));
    };

/** `open(executor, aead, nonce, associated_data, data, tag, token)`. */
template <class Engine, class Aead, class Executor, class Token>
concept async_open = requires(
    Executor completion_executor, Aead& aead, std::span<std::uint8_t const> nonce_bytes,
    std::span<std::uint8_t const> associated_data_bytes, std::span<std::uint8_t> data_bytes,
    std::span<std::uint8_t const> tag_bytes, Token&& token) {
    Engine::open(completion_executor, aead, nonce_bytes, associated_data_bytes, data_bytes,
                 tag_bytes, std::forward<Token>(token));
};

/** `sign(executor, key_pair, scheme, input, token)`: the message itself, as a view. */
template <class Engine, class Keypair, class Scheme, class Executor, class Token>
concept async_sign =
    requires(Executor completion_executor, Keypair const& key_pair, Scheme signing_scheme,
             std::span<std::uint8_t const> input_bytes, Token&& token) {
        Engine::sign(completion_executor, key_pair, signing_scheme, input_bytes,
                     std::forward<Token>(token));
    };

/** `verify(executor, scheme, policy, signature, input, public_key, token)`. */
template <class Engine, class Scheme, class Policy, class Signature, class PublicKey,
          class Executor, class Token>
concept async_verify =
    requires(Executor completion_executor, Scheme signing_scheme, Policy verification_policy,
             Signature signature, std::span<std::uint8_t const> input_bytes, PublicKey public_key,
             Token&& token) {
        Engine::verify(completion_executor, signing_scheme, verification_policy, signature,
                       input_bytes, public_key, std::forward<Token>(token));
    };

/** `agree(executor, key_pair, peer_public_key, token)`. */
template <class Engine, class Keypair, class PeerPublicKey, class Executor, class Token>
concept async_agree = requires(Executor completion_executor, Keypair const& key_pair,
                               PeerPublicKey const& peer_public_key, Token&& token) {
    Engine::agree(completion_executor, key_pair, peer_public_key, std::forward<Token>(token));
};

/**
 * `export_secret(executor, key_pair, token)`: an extractable opaque key's secret bytes, which
 * WebCrypto's `exportKey` gives asynchronously; a non-extractable key has none (design D6).
 */
template <class Engine, class Keypair, class Executor, class Token>
concept async_export =
    requires(Executor completion_executor, Keypair const& key_pair, Token&& token) {
        Engine::export_secret(completion_executor, key_pair, std::forward<Token>(token));
    };

}  // namespace webcpp::crypto::detail::backend

#endif  // WEBCPP_CRYPTO_DETAIL_BACKEND_ASYNCHRONOUS_HPP
