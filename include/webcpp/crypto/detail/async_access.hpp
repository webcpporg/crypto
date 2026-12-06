// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

#ifndef WEBCPP_CRYPTO_DETAIL_ASYNC_ACCESS_HPP
#define WEBCPP_CRYPTO_DETAIL_ASYNC_ACCESS_HPP

#include <webcpp/crypto/config.hpp>

#include <webcpp/crypto/detail/defaults.hpp>

#include <boost/system/result.hpp>

#include <cstddef>
#include <cstdint>
#include <span>

namespace webcpp::crypto {

/**
 * The backend of the asynchronous family when a call names none (ruling R-A4): the synchronous
 * function's, `default_backend_t<Family>`, on every target, Emscripten included.
 *
 * The browser's backend is never a default: a program names it in the type to reach WebCrypto.
 * Declared here, beside the asynchronous family's other shared pieces, so that a curve's header
 * defaults its asynchronous members' backend to it as `<webcpp/crypto/async.hpp>` defaults the free
 * forms', without including Asio.
 *
 * @tparam Family A family tag of `families` that has a default.
 */
template <class Family>
using default_async_backend_t = default_backend_t<Family>;

}  // namespace webcpp::crypto

namespace webcpp::crypto::detail {

/**
 * The empty objects of the asynchronous family's error completions (ruling R-A3): an operation
 * that completes with `void(error_code, T)` gives, on an error, the object a move leaves (a
 * `secure::secret<N>` or an array of zeros, a `gcm` or a key pair without a key), whose every
 * member refuses with `invalid_state` where it has members.
 *
 * Each such type whose default constructor is private befriends this class; a type whose
 * default constructor is public (`secure::secret<N>`, `std::array`) needs no friendship.
 */
struct async_access {
    /**
     * An empty `T`: its default constructor, private through friendship or public, or the
     * value-initialisation of an aggregate (an array of zeros).
     *
     * @tparam T The completion's value type.
     * @return The empty object.
     */
    template <class T>
    [[nodiscard]] static T empty() noexcept {
        static_assert(noexcept(T{}),
                      "webcpp::crypto: an error completion's empty value is made without failing");
        return T{};
    }

    /**
     * Whether @ref empty makes a `T`: its default constructor, public or private through
     * friendship, reachable from this class and `noexcept`. The asynchronous family's fallbacks
     * read it before they post a type crypto does not know.
     *
     * @tparam T The completion's value type.
     */
    template <class T>
    static constexpr bool makes_empty_v = requires {
        { T{} } noexcept;
    };

    /**
     * A key pair's generation, without the guard and the synchronous form's refusal: the work an
     * asynchronous engine runs for `generate<Keypair>`, its backend's own key when the engine
     * draws one (design R3). The engine's caller holds the guard.
     *
     * @tparam Keypair An Ed25519, an X25519 or a P-256 key pair.
     * @return The key pair, or the error `generate` would give.
     */
    template <class Keypair>
    [[nodiscard]] static auto generated() noexcept {
        return Keypair::generated();
    }

    /**
     * A key pair's agreement with a peer's public key, without the guard and the synchronous
     * form's refusal: the work an asynchronous engine runs for `agree`.
     *
     * @tparam Keypair An X25519 or a P-256 key pair.
     * @tparam PeerKey The peer's public key's type, the key pair's `public_key_type`.
     * @param key_pair The key pair.
     * @param peer_key The peer's public key.
     * @return The shared secret, or the error `agree` would give.
     */
    template <class Keypair, class PeerKey>
    [[nodiscard]] static auto agreed(Keypair const& key_pair, PeerKey const& peer_key) noexcept {
        return key_pair.agreed(peer_key);
    }

    /**
     * A P-256 key pair's signature of a digest, S made low, without the guard and the synchronous
     * form's refusal: the work an asynchronous engine runs for `sign` once it has hashed the
     * message.
     *
     * @tparam Keypair A P-256 key pair.
     * @tparam Digest The digest's view, 32 bytes.
     * @param key_pair The key pair.
     * @param digest_bytes The message's SHA-256.
     * @return The signature, or the error `sign` would give.
     */
    template <class Keypair, class Digest>
    [[nodiscard]] static auto signed_digest(Keypair const& key_pair,
                                            Digest const& digest_bytes) noexcept {
        return key_pair.signed_digest(digest_bytes);
    }

    /**
     * A P-256 key pair's fresh scalar, drawn from the system's generator until it is below the
     * group order, as `generate` draws it: the work an asynchronous engine runs for
     * `generate<Keypair>` on a backend that imports the scalar it draws (design R9 of
     * browser-backend).
     *
     * @tparam Keypair A P-256 key pair.
     * @tparam Scalar `secure::secret<32>`.
     * @param scalar_bytes The scalar, written.
     * @return Nothing; `entropy_unavailable`.
     */
    template <class Keypair, class Scalar>
    [[nodiscard]] static boost::system::result<void> drawn_scalar(Scalar& scalar_bytes) noexcept {
        return Keypair::drawn_scalar(scalar_bytes);
    }

    /**
     * A P-256 key pair's signature made low S, in constant time, as `sign` makes the engine's: the
     * work an asynchronous engine runs on the signature its backend gave.
     *
     * @tparam Keypair A P-256 key pair.
     * @tparam Bytes The signature's 64 bytes, `std::array`, normalized in place.
     * @param signature_bytes r then s.
     * @return The signature, S low.
     */
    template <class Keypair, class Bytes>
    [[nodiscard]] static auto low_s_signature(Bytes& signature_bytes) noexcept {
        return Keypair::low_s_signature(signature_bytes);
    }

    /**
     * An AEAD's guards of a message, in the documented order (the state, the nonce, the tag, the
     * lengths), none reading a byte of the spans: what an asynchronous engine checks before it
     * starts the backend's operation, so that a refusal leaves the data untouched.
     *
     * @tparam Aead `ciphers::gcm<Cipher>`.
     * @param aead The AEAD.
     * @param nonce_bytes The nonce.
     * @param associated_data_bytes The associated data.
     * @param byte_count The message's size.
     * @param tag_bytes The tag's size: `Aead::tag_size` for a seal.
     * @return Nothing, or the guard's error.
     */
    template <class Aead>
    [[nodiscard]] static boost::system::result<void> guard_message(
        Aead const& aead, std::span<std::uint8_t const> nonce_bytes,
        std::span<std::uint8_t const> associated_data_bytes, std::size_t byte_count,
        std::size_t tag_bytes) noexcept {
        return aead.guard_message(nonce_bytes, associated_data_bytes, byte_count, tag_bytes);
    }

    /**
     * An AEAD's engine state, which an asynchronous engine reads at the start of an operation and
     * fills when an import settles.
     *
     * @tparam Aead `ciphers::gcm<Cipher>`.
     * @param aead The AEAD.
     * @return Its engine's state.
     */
    template <class Aead>
    [[nodiscard]] static auto& engine_state(Aead& aead) noexcept {
        return aead.state_;
    }

    /**
     * Marks an AEAD keyed, once an asynchronous engine filled its state with a key.
     *
     * @tparam Aead `ciphers::gcm<Cipher>`.
     * @param aead The AEAD, its state keyed.
     */
    template <class Aead>
    static void mark_keyed(Aead& aead) noexcept {
        aead.keyed_ = true;
    }

    /**
     * Marks an X25519 key pair keyed once an asynchronous engine filled its state, its public key
     * copied from the state as the synchronous forms copy it: the key pair keeps its own.
     *
     * @tparam Keypair `curves::x25519::basic_keypair<Backend>`.
     * @param key_pair The key pair, its state keyed.
     * @return Nothing, or the engine's error, the key pair left unkeyed.
     */
    template <class Keypair>
    [[nodiscard]] static boost::system::result<void> mark_keyed_with_public(
        Keypair& key_pair) noexcept {
        auto const copied = Keypair::engine::public_key(key_pair.state_, key_pair.public_bytes_);
        if (copied) {
            key_pair.keyed_ = true;
        }
        return copied;
    }
};

}  // namespace webcpp::crypto::detail

#endif  // WEBCPP_CRYPTO_DETAIL_ASYNC_ACCESS_HPP
