// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

/**
 `basic_box`, NaCl's and libsodium's `crypto_box`, on X25519's typed keys: an X25519 key pair
 agrees a key with a peer's X25519 public key once (libsodium's `beforenm`), then each message is
 sealed and opened in place with
 XSalsa20-Poly1305, or XChaCha20-Poly1305, the tag apart. `box` and `box_xchacha20poly1305` name
 the two families on their default backend, libsodium on every target, whose header this one
 includes when the program links it; a program that uses them without linking it stops where it
 calls them, with the Jamfile line that links it.

 The namespace is named by the problem the construction solves, encryption to a public key, as
 `ciphers` holds the symmetric ciphers and `curves` the curve primitives: `crypto::hybrid` is
 left free for the post-quantum hybrids (X25519MLKEM768, X-Wing), which the word now names, and
 a later HPKE (RFC 9180) joins the boxes here. A box is a
 `secret_key_encryption::authenticated_box` (design D5, R21), whose header, which this one
 includes, holds the free forms of every box: `secret_key_encryption::seal(box, nonce, data)` and
 `secret_key_encryption::open(box, nonce, data, tag)`, named in full; none is declared here.

 On Emscripten, every function on libsodium may return `entropy_unavailable`, or
 `errc::not_supported` where there is no generator, while libsodium is not yet initialised and
 the browser's generator fails, as `backends::sodium` says.

 @see "Boxes", in the guide.
*/
#ifndef WEBCPP_CRYPTO_PUBLIC_KEY_ENCRYPTION_BOX_HPP
#define WEBCPP_CRYPTO_PUBLIC_KEY_ENCRYPTION_BOX_HPP

#include <webcpp/crypto/config.hpp>

#include <webcpp/crypto/curves/x25519.hpp>
#include <webcpp/crypto/detail/asynchronous.hpp>
#include <webcpp/crypto/detail/backend/boxes.hpp>
#include <webcpp/crypto/detail/capabilities.hpp>
#include <webcpp/crypto/detail/defaults.hpp>
#include <webcpp/crypto/detail/engines.hpp>
#include <webcpp/crypto/detail/limits.hpp>
#include <webcpp/crypto/error.hpp>
#include <webcpp/crypto/secret_key_encryption/authenticated_box.hpp>
#include <webcpp/secure/erase_secret.hpp>
#include <webcpp/secure/timing_guard.hpp>

#include <boost/hash2/digest.hpp>
#include <boost/system/result.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <type_traits>
#include <utility>

namespace webcpp::crypto::detail {

/**
 * What a `public_key_encryption::basic_box` of the family `Family` stores on a backend whose header
 * does not specialise it: nothing, since its engine refuses the backend where the box is used.
 */
template <class Family, class Backend>
struct box_state {};

/**
 * The work of a box on a backend, whose specialisation provides
 * `init(state&, secret_key, peer_public_key)`, `seal(state&, nonce, data, tag&)`,
 * `open(state&, nonce, data, tag const&)`, `move(to, from)` and `reset(state&)`; the primary
 * refuses (defined at the end of this header).
 */
template <class Family, class Backend>
struct box_engine;

/** Whether `Family` is one of the families `public_key_encryption::basic_box` takes. */
template <class Family>
inline constexpr bool box_family = false;

/** X25519-XSalsa20-Poly1305, `crypto_box`, is a box family. */
template <>
inline constexpr bool box_family<families::box_xsalsa20poly1305> = true;

/** X25519-XChaCha20-Poly1305, `crypto_box_curve25519xchacha20poly1305`, is a box family. */
template <>
inline constexpr bool box_family<families::box_xchacha20poly1305> = true;

/**
 * The family whose default backend `public_key_encryption::basic_box` takes: `Family` itself when
 * it is a box family, and otherwise `families::box_xsalsa20poly1305`, so that a type with no
 * default of its own reaches `basic_box`'s refusal of it, and adds no error of its own before it.
 */
template <class Family>
using box_default_family =
    std::conditional_t<box_family<Family>, Family, families::box_xsalsa20poly1305>;

/**
 * Whether the engine of a public-key box family on a backend has its capability (design D9): true
 * for the family's primary engine, whose generated refusal speaks, and for a test's unmarked
 * stand-in, taken at its word; for an engine a backend's header specialises
 * (`specialized_engine_v`), the capability, asserted by a message that names it. Each public member
 * that calls the engine asks it first.
 *
 * @tparam Family The box's family.
 * @tparam Engine Its engine on the backend.
 * @return Whether the member may call the engine.
 */
template <class Family, class Engine>
constexpr bool box_capability_checked() noexcept {
    if constexpr (!specialized_engine_v<Engine>) {
        return true;
    } else {
        if constexpr (std::is_same_v<Family, families::box_xsalsa20poly1305>) {
            static_assert(
                backend::box<Engine>,
                "webcpp::crypto: this backend has the XSalsa20-Poly1305 box but not "
                "crypto::capabilities::box_xsalsa20poly1305: the box is not available on it.");
        }
        if constexpr (std::is_same_v<Family, families::box_xchacha20poly1305>) {
            static_assert(
                backend::box<Engine>,
                "webcpp::crypto: this backend has the XChaCha20-Poly1305 box but not "
                "crypto::capabilities::box_xchacha20poly1305: the box is not available on it.");
        }
        return backend::box<Engine>;
    }
}

}  // namespace webcpp::crypto::detail

namespace webcpp::crypto::public_key_encryption {

/**
 * `crypto_box`: authenticated encryption between two key pairs.
 *
 * `from_keys` agrees a key from the own X25519 key pair and the peer's X25519 public key, once
 * per pair of keys
 * (libsodium's `beforenm`); `seal` and `open` then work in place, the tag apart, under that key.
 * Either party of the pair can have written a message: the box proves that it comes from one of
 * them, not which.
 *
 * An object holds the agreed key, the state that every message uses: it is used by one thread
 * at a time, moved and not copied, and wiped when moved from and destroyed. A nonce is
 * never repeated for one pair of keys, in either direction: two messages under one pair and
 * one nonce reveal the XOR of their plaintexts and let an attacker forge tags. Its 24 bytes are
 * safe to draw at random for every message.
 *
 * @tparam Family `families::box_xsalsa20poly1305`, NaCl's `crypto_box`, or
 * `families::box_xchacha20poly1305`, libsodium's `crypto_box_curve25519xchacha20poly1305`.
 * @tparam Backend The backend; by default the family's.
 */
template <class Family = families::box_xsalsa20poly1305,
          class Backend = default_backend_t<detail::box_default_family<Family>>>
class basic_box {
    // The first error a program that names another type sees, and its only one: the default
    // backend reads a box family's default in the type's place.
    static_assert(detail::box_family<Family>,
                  "webcpp::crypto: public_key_encryption::basic_box takes a box family: "
                  "families::box_xsalsa20poly1305 or families::box_xchacha20poly1305.");

    using state_type = detail::box_state<Family, Backend>;
    using engine = detail::box_engine<Family, Backend>;

public:
    /** The backend. */
    using backend_type = Backend;
    /** The family of the capability table, which `supports_v` reads. */
    using family_type = Family;
    /** The algorithm of the capability table: the family's own tag, its one algorithm. */
    using name_type = Family;
    /** The tag, Boost.Hash2's digest of `tag_size` bytes. */
    using result_type = boost::hash2::digest<16>;
    /** The own key pair's type, of the box's backend. */
    using keypair_type = curves::x25519::basic_keypair<Backend>;
    /** The peer's public key's type. */
    using public_key_type = curves::x25519::public_key;

    // A backend that has the box but no X25519 cannot make the key pair it takes: refused where
    // the class is named. A backend without the box is refused by its engine alone.
    static_assert(
        !detail::box_family<Family> || !detail::supported<Family, Family, Backend> ||
            detail::supported<families::x25519, families::x25519, Backend>,
        "webcpp::crypto: public_key_encryption::basic_box takes an X25519 key pair of its "
        "own backend, which has no X25519.");
    /** The secret key's and the peer's public key's size. */
    static constexpr std::size_t key_size = 32;
    /** The nonce's size, exactly. */
    static constexpr std::size_t nonce_size = 24;
    /** The tag's size. */
    static constexpr std::size_t tag_size = 16;
    /**
     * The longest message, 2^64 - 17 bytes: libsodium's `crypto_box_MESSAGEBYTES_MAX` on a 64-bit
     * target.
     *
     * On a 32-bit target, wasm32 among them, libsodium's is 2^32 - 17 bytes, more than a
     * message there can be, since the 4 GiB of memory also hold the program.
     */
    static constexpr std::uint64_t max_message_size = ~std::uint64_t{0} - 16;

    /**
     * Agrees the box's key from the own key pair and the peer's public key.
     *
     * @param own_keypair The own X25519 key pair, read here alone: the box keeps the agreed key,
     * not the key pair.
     * @param peer_public_key The peer's X25519 public key.
     * @return The box; `invalid_state` for a key pair moved from; `weak_public_key` for a peer
     * key of small order, whose shared secret an attacker knows; `backend_failure` when the
     * backend cannot start.
     */
    [[nodiscard]] static boost::system::result<basic_box> from_keys(
        keypair_type const& own_keypair, public_key_type const& peer_public_key) noexcept {
        secure::timing_guard const timing_scope;
        if constexpr (!detail::box_capability_checked<Family, engine>()) {
            // Never compiled into a program: the capability's assertion stopped the build.
            return error::backend_failure;
        } else {
            if constexpr (detail::asynchronous_backend_v<Backend>) {
                // WebCrypto has no crypto_box: the refusal names the backends that have it (design
                // D6).
                detail::refuse_on_asynchronous_backend<Family, Backend>();
                return error::backend_failure;
            } else {
                if (!detail::x25519_access::keyed(own_keypair)) {
                    return error::invalid_state;
                }
                basic_box made_object;
                auto const agreement_result = engine::init(
                    made_object.state_, detail::x25519_access::secret_bytes(own_keypair),
                    std::span<std::uint8_t const, key_size>(peer_public_key.bytes()));
                if (!agreement_result) {
                    return agreement_result.error();
                }
                made_object.keyed_ = true;
                return made_object;
            }
        }
    }

    /**
     * Moves the key; the source is wiped and empty.
     *
     * Moving an empty object gives an empty one.
     *
     * @param moved_source The source, empty afterwards.
     */
    basic_box(basic_box&& moved_source) noexcept
        : keyed_(std::exchange(moved_source.keyed_, false)) {
        if (keyed_) {
            engine::move(state_, moved_source.state_);
        }
    }

    /**
     * Moves the key over this one, which is wiped first; an empty source gives an empty object.
     *
     * @param moved_source The source, empty afterwards.
     * @return This object.
     */
    basic_box& operator=(basic_box&& moved_source) noexcept {
        if (this != &moved_source) {
            engine::reset(state_);
            keyed_ = std::exchange(moved_source.keyed_, false);
            if (keyed_) {
                engine::move(state_, moved_source.state_);
            }
        }
        return *this;
    }

    /** Not copyable: a key has one owner, which wipes it. */
    basic_box(basic_box const&) = delete;
    /** Not copyable: a key has one owner, which wipes it. */
    basic_box& operator=(basic_box const&) = delete;

    /** Wipes the key. */
    ~basic_box() { engine::reset(state_); }

    /**
     * Seals a message in place: `data_bytes` holds the plaintext before and the ciphertext
     * after.
     *
     * The nonce may lie in `data_bytes`: it is read before the first byte is written.
     *
     * When the backend fails, `data_bytes` is zeroed, as a failed open's is: neither the
     * plaintext nor bytes that look sealed are left; a guard's refusal leaves it untouched.
     *
     * @param nonce_bytes The nonce, `nonce_size` bytes, never repeated for this pair of keys.
     * @param data_bytes The message.
     * @return The tag; `invalid_state` moved from; `invalid_nonce_size`; `message_too_long`;
     * `backend_failure`.
     */
    [[nodiscard]] boost::system::result<result_type> seal(
        std::span<std::uint8_t const> nonce_bytes, std::span<std::uint8_t> data_bytes) noexcept {
        secure::timing_guard const timing_scope;
        if constexpr (!detail::box_capability_checked<Family, engine>()) {
            // Never compiled into a program: the capability's assertion stopped the build.
            return error::backend_failure;
        } else {
            if constexpr (detail::asynchronous_backend_v<Backend>) {
                // WebCrypto has no crypto_box: the refusal names the backends that have it (design
                // D6).
                detail::refuse_on_asynchronous_backend<Family, Backend>();
                return error::backend_failure;
            } else {
                auto const guard_result = guard_message(nonce_bytes, data_bytes.size(), tag_size);
                if (!guard_result) {
                    return guard_result.error();
                }
                result_type tag_bytes{};
                auto const seal_result =
                    engine::seal(state_, nonce_bytes.first<nonce_size>(), data_bytes, tag_bytes);
                if (!seal_result) {
                    secure::erase_secret(data_bytes);
                    return seal_result.error();
                }
                return tag_bytes;
            }
        }
    }

    /**
     * Seals a message in place, asynchronously: `seal` run when the operation is initiated, its
     * result posted to `completion_executor`; the member form of
     * `secret_key_encryption::async_seal(executor, box, nonce_bytes, data_bytes, token)`, which
     * calls it.
     *
     * The object and the spans are the caller's until the completion; `data_bytes` holds the
     * ciphertext at the completion. On a native backend only: on a backend that completes by
     * itself the call stops the build (design D6).
     *
     * Declared here and defined in `<webcpp/crypto/async.hpp>`, which a program includes to call
     * it, with `<library>/webcpp/asio//asio` in its Jamfile.
     *
     * @tparam Executor The executor's type, an Asio executor (an `io_context`'s or a strand's).
     * @tparam CompletionToken Any completion token for the signature `completion_token` states.
     * @param completion_executor The executor the completion is posted to.
     * @param nonce_bytes The nonce, `nonce_size` bytes, never repeated for this pair of keys.
     * @param data_bytes The message.
     * @param completion_token The completion token, of signature
     * `void(boost::system::error_code, result_type)`: the tag; on an error the zeroed tag (the
     * errors of `seal`).
     * @return What the completion token's `async_result` gives.
     */
    template <class Executor, class CompletionToken>
    auto async_seal(Executor const& completion_executor, std::span<std::uint8_t const> nonce_bytes,
                    std::span<std::uint8_t> data_bytes, CompletionToken&& completion_token);

    /**
     * Opens a message in place: `data_bytes` holds the ciphertext before and the plaintext
     * after.
     *
     * When the tag does not match, or the backend fails, `data_bytes` is zeroed; a guard's
     * refusal leaves it untouched.
     *
     * @param nonce_bytes The nonce of the seal, which may lie in `data_bytes`.
     * @param data_bytes The ciphertext.
     * @param tag_bytes The seal's tag, `tag_size` bytes, which may lie anywhere, `data_bytes`
     * included.
     * @return Nothing; `invalid_state` moved from; `invalid_nonce_size`; `invalid_tag_size`;
     * `message_too_long`; `authentication_failed`; `backend_failure`.
     */
    [[nodiscard]] boost::system::result<void> open(
        std::span<std::uint8_t const> nonce_bytes, std::span<std::uint8_t> data_bytes,
        std::span<std::uint8_t const> tag_bytes) noexcept {
        secure::timing_guard const timing_scope;
        if constexpr (!detail::box_capability_checked<Family, engine>()) {
            // Never compiled into a program: the capability's assertion stopped the build.
            return error::backend_failure;
        } else {
            if constexpr (detail::asynchronous_backend_v<Backend>) {
                // WebCrypto has no crypto_box: the refusal names the backends that have it (design
                // D6).
                detail::refuse_on_asynchronous_backend<Family, Backend>();
                return error::backend_failure;
            } else {
                auto const guard_result =
                    guard_message(nonce_bytes, data_bytes.size(), tag_bytes.size());
                if (!guard_result) {
                    return guard_result.error();
                }
                // The tag may lie in data, which decryption overwrites: a copy is checked.
                std::array<std::uint8_t, tag_size> expected_tag{};
                std::ranges::copy(tag_bytes, expected_tag.begin());
                auto const open_result =
                    engine::open(state_, nonce_bytes.first<nonce_size>(), data_bytes, expected_tag);
                if (!open_result) {
                    secure::erase_secret(data_bytes);
                    return open_result.error();
                }
                return {};
            }
        }
    }

    /**
     * Opens a message in place, asynchronously: `open` run when the operation is initiated, its
     * result posted to `completion_executor`; the member form of
     * `secret_key_encryption::async_open(executor, box, nonce_bytes, data_bytes, tag_bytes,
     * token)`, which calls it.
     *
     * The object and the spans are the caller's until the completion; `data_bytes` holds the
     * plaintext at a successful completion, and is zeroed by a wrong tag. On a native backend
     * only: on a backend that completes by itself the call stops the build (design D6).
     *
     * Declared here and defined in `<webcpp/crypto/async.hpp>`, which a program includes to call
     * it, with `<library>/webcpp/asio//asio` in its Jamfile.
     *
     * @tparam Executor The executor's type, an Asio executor (an `io_context`'s or a strand's).
     * @tparam CompletionToken Any completion token for the signature `completion_token` states.
     * @param completion_executor The executor the completion is posted to.
     * @param nonce_bytes The nonce of the seal.
     * @param data_bytes The ciphertext.
     * @param tag_bytes The seal's tag, `tag_size` bytes.
     * @param completion_token The completion token, of signature `void(boost::system::error_code)`
     * (`open`'s errors).
     * @return What the completion token's `async_result` gives.
     */
    template <class Executor, class CompletionToken>
    auto async_open(Executor const& completion_executor, std::span<std::uint8_t const> nonce_bytes,
                    std::span<std::uint8_t> data_bytes, std::span<std::uint8_t const> tag_bytes,
                    CompletionToken&& completion_token);

private:
    basic_box() noexcept = default;

    // Every guard of a message, in the documented order: the state, the nonce, the tag (open's;
    // seal passes tag_size), the length. None reads a byte of the spans.
    [[nodiscard]] boost::system::result<void> guard_message(
        std::span<std::uint8_t const> nonce_bytes, std::size_t byte_count,
        std::size_t tag_bytes) const noexcept {
        if (!keyed_) {
            return error::invalid_state;
        }
        if (nonce_bytes.size() != nonce_size) {
            return error::invalid_nonce_size;
        }
        if (tag_bytes != tag_size) {
            return error::invalid_tag_size;
        }
        if (detail::exceeds(byte_count, max_message_size)) {
            return error::message_too_long;
        }
        return {};
    }

    state_type state_{};
    bool keyed_ = false;
};

/** `crypto_box`, X25519-XSalsa20-Poly1305, on its default backend: NaCl's box. */
using box = basic_box<>;

/** `crypto_box_curve25519xchacha20poly1305`, X25519-XChaCha20-Poly1305, on its default backend. */
using box_xchacha20poly1305 = basic_box<families::box_xchacha20poly1305>;

// Each box is an authenticated_box, and no AEAD (design D5's table).
static_assert(secret_key_encryption::authenticated_box<
              basic_box<families::box_xsalsa20poly1305, detail::concept_check_backend>>);
static_assert(secret_key_encryption::authenticated_box<
              basic_box<families::box_xchacha20poly1305, detail::concept_check_backend>>);
static_assert(!secret_key_encryption::aead::cipher<
              basic_box<families::box_xsalsa20poly1305, detail::concept_check_backend>>);

}  // namespace webcpp::crypto::public_key_encryption

namespace webcpp::crypto::detail {

/**
 * The refusal of a box family on a backend whose header does not specialise its engine.
 *
 * A backend that completes by itself has none here: every member of the box refuses it first
 * (`detail/asynchronous.hpp`), and that text is the build's one message, while the box's
 * destructor, which a kept `from_keys` result names, reaches this engine after it.
 */
template <class Family, class Backend, bool = asynchronous_backend_v<Backend>>
struct box_refusal {};

/** X25519-XSalsa20-Poly1305's refusal, which names what the program needs. */
template <class Backend>
struct box_refusal<families::box_xsalsa20poly1305, Backend, false> {
    WEBCPP_CRYPTO_DETAIL_REFUSE_BOX_XSALSA20POLY1305(Backend);
};

/** X25519-XChaCha20-Poly1305's refusal (see the first). */
template <class Backend>
struct box_refusal<families::box_xchacha20poly1305, Backend, false> {
    WEBCPP_CRYPTO_DETAIL_REFUSE_BOX_XCHACHA20POLY1305(Backend);
};

/**
 * A box's engine on a backend whose header does not specialise it: the family's refusal
 * (`detail/capabilities.hpp`). Its functions are never called: the refusal stops the build
 * where the class is instantiated, and they keep the compiler from adding errors of their own
 * after it; those that return report `backend_failure`, so that a path the refusal missed
 * fails closed.
 */
template <class Family, class Backend>
struct box_engine : box_refusal<Family, Backend> {
    /** Never called; fails closed. */
    template <class... Arguments>
    [[nodiscard]] static boost::system::result<void> init(Arguments&&... /*arguments*/) noexcept {
        return error::backend_failure;
    }

    /** Never called; fails closed. */
    template <class... Arguments>
    [[nodiscard]] static boost::system::result<void> seal(Arguments&&... /*arguments*/) noexcept {
        return error::backend_failure;
    }

    /** Never called; fails closed. */
    template <class... Arguments>
    [[nodiscard]] static boost::system::result<void> open(Arguments&&... /*arguments*/) noexcept {
        return error::backend_failure;
    }

    /** Never called. */
    template <class... Arguments>
    static void move(Arguments&&... /*arguments*/) noexcept {}

    /** Never called. */
    template <class... Arguments>
    static void reset(Arguments&&... /*arguments*/) noexcept {}
};

}  // namespace webcpp::crypto::detail

/** Defined once this header's declarations are, which libsodium's engine specialises. */
// NOLINTNEXTLINE(modernize-macro-to-enum): read by backends/sodium.hpp's #if, not a value
#define WEBCPP_CRYPTO_DETAIL_BOX_DECLARED 1

// The default backend's engines, when the program links it (design D32): libsodium on every
// target. Its header specialises them for this header, wherever it was first included.
#if (defined(WEBCPP_CRYPTO_DETAIL_DEFAULT_BOX_XSALSA20POLY1305_SODIUM) ||   \
     defined(WEBCPP_CRYPTO_DETAIL_DEFAULT_BOX_XCHACHA20POLY1305_SODIUM)) && \
    defined(WEBCPP_CRYPTO_HAS_SODIUM)
#include <webcpp/crypto/backends/sodium.hpp>
#endif

#endif  // WEBCPP_CRYPTO_PUBLIC_KEY_ENCRYPTION_BOX_HPP
