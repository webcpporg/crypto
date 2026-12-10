// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

/**
 secp256k1 on libsecp256k1: a key pair made from its 32-byte secret key, which `secret()` gives
 back, and its typed public key, `curves::secp256k1::public_key`, made from SEC1 bytes by
 `public_key::from_bytes` and giving its compressed, uncompressed and x-only forms;
 `key.sign(scheme, input)` with `crypto::signing_schemes::ecdsa_sha256` (hedged too),
 `crypto::signing_schemes::ecdsa_sha256_recoverable`,
 `crypto::signing_schemes::ecdsa_keccak256_recoverable` (Ethereum's, over Keccak-256: a message
 needs `/third_party//xkcp`) and `crypto::signing_schemes::schnorr` (BIP340), the input a message
 or, for ECDSA, `crypto::signing_schemes::prehashed{digest}`, each giving its own signature type,
 `ecdsa_signature`, `recoverable_signature` (both recoverable schemes) and `schnorr_signature`;
 `crypto::verify` of ECDSA against the public key, under
 `crypto::verification_policies::low_s_only`, and of Schnorr against the public key or its typed
 x-only key, `curves::secp256k1::xonly_public_key` (BIP340's, made by its `from_bytes`, a public
 key's `xonly()` or a key pair's `xonly_public_key()`, tweaked by its `tweak_add` and checked by
 its `verify_tweak`), under `crypto::verification_policies::canonical`; `recover`, the signer's
 key, under either recoverable scheme and `low_s_only`; ECDH
 in three forms, `agree` (the shared x, as P-256's), `agree_hashed` and `agree_point`, each a
 secret; and the workspace a function over many keys borrows. Its keys' and signatures' formats,
 `codecs::encode` and `codecs::decode` and the types' members `encode` and `decode`, are
 `<webcpp/crypto/curves/secp256k1/formats.hpp>`'s.

 @see "secp256k1", in the guide.
*/
#ifndef WEBCPP_CRYPTO_CURVES_SECP256K1_HPP
#define WEBCPP_CRYPTO_CURVES_SECP256K1_HPP

#include <webcpp/crypto/config.hpp>

#include <webcpp/crypto/backends/secp256k1.hpp>
#include <webcpp/crypto/detail/capabilities.hpp>
#include <webcpp/crypto/detail/curve_of.hpp>
#include <webcpp/crypto/detail/defaults.hpp>
#include <webcpp/crypto/detail/format_members.hpp>
#include <webcpp/crypto/detail/signature.hpp>
#include <webcpp/crypto/error.hpp>
#include <webcpp/crypto/keypair.hpp>
#include <webcpp/crypto/random_device.hpp>  // lint-world: the context's randomisation and generate()'s key
#include <webcpp/crypto/signing.hpp>
#include <webcpp/secure/erase_secret.hpp>
#include <webcpp/secure/secret.hpp>
#include <webcpp/secure/timing_guard.hpp>

#ifdef WEBCPP_HASH_HAS_XKCP
#include <webcpp/hash/keccak.hpp>  // crypto::signing_schemes::ecdsa_keccak256_recoverable's hash of a message

#include <boost/hash2/digest.hpp>
#endif

#include <boost/system/result.hpp>

#include <algorithm>
#include <array>
#include <compare>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <memory_resource>
#include <span>
#include <type_traits>
#include <utility>

namespace webcpp::crypto::curves::secp256k1 {

template <class Backend>
class basic_keypair;

class public_key;

class xonly_public_key;

}  // namespace webcpp::crypto::curves::secp256k1

namespace webcpp::crypto::detail {

/** The tag of `curves::secp256k1::ecdsa_signature`. */
struct secp256k1_ecdsa_signature_tag {
    /** No recovery id. */
    static constexpr bool recoverable = false;
    /** ECDSA: `is_low_s()` and `low_s()`. */
    static constexpr bool ecdsa = true;

    /**
     * Whether the signature is in its low-S form: 0 < r < n and 0 < s <= (n - 1) / 2
     * (`secp256k1_ecdsa_signature_normalize`), under libsecp256k1's guard, canary and self-test. It
     * does not verify the signature.
     *
     * @param signature_bytes The signature's 64 bytes.
     * @return Whether it is low S.
     */
    [[nodiscard]] static bool is_low_s(std::span<std::uint8_t const, 64> signature_bytes) noexcept;

    /**
     * The low-S form of the signature: s replaced by n - s when it is above (n - 1) / 2.
     *
     * @param signature_bytes The signature's 64 bytes.
     * @return The low-S bytes; `invalid_signature` when r or s is 0 or not below n.
     */
    [[nodiscard]] static boost::system::result<std::array<std::uint8_t, 64>> low_s(
        std::span<std::uint8_t const, 64> signature_bytes) noexcept;
};

/** The tag of `curves::secp256k1::recoverable_signature`. */
struct secp256k1_recoverable_signature_tag {
    /** The last byte is the recovery id. */
    static constexpr bool recoverable = true;
    /** ECDSA: `is_low_s()` and `low_s()`. */
    static constexpr bool ecdsa = true;

    /**
     * Whether the signature is in its low-S form: 0 < r < n and 0 < s <= (n - 1) / 2, and the
     * recovery id 0 to 3 (`secp256k1_ecdsa_signature_normalize`), under libsecp256k1's guard,
     * canary and self-test. It does not verify the signature.
     *
     * @param signature_bytes The signature's 65 bytes.
     * @return Whether it is low S.
     */
    [[nodiscard]] static bool is_low_s(std::span<std::uint8_t const, 65> signature_bytes) noexcept;

    /**
     * The low-S form of the signature: s replaced by n - s when it is above (n - 1) / 2, with bit 0
     * of the recovery id flipped, which keeps the signer.
     *
     * @param signature_bytes The signature's 65 bytes.
     * @return The low-S bytes; `invalid_signature` when r or s is 0 or not below n, or the recovery
     * id is above 3.
     */
    [[nodiscard]] static boost::system::result<std::array<std::uint8_t, 65>> low_s(
        std::span<std::uint8_t const, 65> signature_bytes) noexcept;
};

/** The tag of `curves::secp256k1::schnorr_signature`. */
struct secp256k1_schnorr_signature_tag {
    /** No recovery id. */
    static constexpr bool recoverable = false;
    /** Not ECDSA: no low S. */
    static constexpr bool ecdsa = false;
};

/** The engine of the key pair (design D8): its state, which every other engine reads. */
using secp256k1_key_engine = secp256k1_engine_of<backend::secp256k1_capabilities::key>;
/** The engine of the points and x-only keys. */
using secp256k1_point_engine = secp256k1_engine_of<backend::secp256k1_capabilities::point>;
/** The engine of ECDSA and its signature's forms. */
using secp256k1_ecdsa_engine = secp256k1_engine_of<backend::secp256k1_capabilities::ecdsa>;
/** The engine of BIP340's Schnorr. */
using secp256k1_schnorr_engine = secp256k1_engine_of<backend::secp256k1_capabilities::schnorr>;
/** The engine of recoverable ECDSA. */
using secp256k1_recoverable_engine =
    secp256k1_engine_of<backend::secp256k1_capabilities::recoverable>;
/** The engine of ECDH. */
using secp256k1_ecdh_engine = secp256k1_engine_of<backend::secp256k1_capabilities::ecdh>;
/** A public point, the point engine's. */
using secp256k1_point = secp256k1_point_engine::point;
/** A BIP340 x-only key, the point engine's. */
using secp256k1_xonly_point = secp256k1_point_engine::xonly_point;

/**
 * The one door of the module headers (those under `curves/secp256k1/`) into a key pair and a public
 * key: the key pair's engine state, whether it is keyed, and a public key's point. It hands out
 * nothing a caller of crypto could not already do through the key pair.
 */
struct secp256k1_access {
    /**
     * Whether a key pair holds a key: false moved from, or after a refused tweak.
     *
     * @param key_pair The key pair.
     * @return Whether it is keyed.
     */
    template <class Backend>
    [[nodiscard]] static bool keyed(
        curves::secp256k1::basic_keypair<Backend> const& key_pair) noexcept;

    /**
     * A key pair's engine state, which the engines that use the key read.
     *
     * @param key_pair The key pair, keyed.
     * @return Its state: its context and key, wiped moved from.
     */
    template <class Backend>
    [[nodiscard]] static secp256k1_key_engine::state const& key_state(
        curves::secp256k1::basic_keypair<Backend> const& key_pair) noexcept;

    /**
     * A public key's point.
     *
     * @param typed_key The public key.
     * @return Its point, the engines'.
     */
    [[nodiscard]] static secp256k1_point const& point(
        curves::secp256k1::public_key const& typed_key) noexcept;

    /**
     * A public key's point, to be written by the function that makes the key.
     *
     * @param typed_key The public key.
     * @return Its point, the engines'.
     */
    [[nodiscard]] static secp256k1_point& point(curves::secp256k1::public_key& typed_key) noexcept;

    /**
     * A public key whose point is zero, not yet a key: the function that returns it writes its
     * point first, and returns an error instead where the engine writes none.
     *
     * @return The unwritten key.
     */
    [[nodiscard]] static curves::secp256k1::public_key make_public_key() noexcept;

    /**
     * An x-only key from the engines' value, which an engine wrote: a valid key, as every
     * `xonly_public_key` is.
     *
     * @param native_key The value, written.
     * @return The typed key.
     */
    [[nodiscard]] static curves::secp256k1::xonly_public_key make_xonly_public_key(
        secp256k1_xonly_point const& native_key) noexcept;

    /**
     * An object of a module header's opaque type (MuSig2's aggregate key, nonces, session and
     * partial signature), not yet written: the function that returns it writes its engine
     * value first, and returns an error instead where the engine writes none.
     *
     * @tparam Opaque The type, whose default constructor is private.
     * @return The unwritten object.
     */
    template <class Opaque>
    [[nodiscard]] static Opaque make_opaque() noexcept {
        return Opaque();
    }

    /**
     * What an opaque type wraps (a module header's, and `xonly_public_key`), its private member
     * `native_value_`: the engine's value, or for a secret nonce the value and what crypto keeps
     * beside it.
     *
     * @tparam Opaque The type, `const` for a read.
     * @param opaque_object The object.
     * @return Its member, `const` when the object is.
     */
    template <class Opaque>
    [[nodiscard]] static auto& native(Opaque& opaque_object) noexcept {
        return opaque_object.native_value_;
    }
};

/**
 * The error of a key pair whose context could not be randomised: every failure of the
 * generator is `entropy_unavailable`, the library's one word for it.
 *
 * Tip: the system's generator answers `errc::not_supported` where there is none (an
 * Emscripten audio worklet); a key pair's caller handles one error for both.
 */
inline boost::system::error_code secp256k1_seed_error(
    boost::system::error_code /*generator*/) noexcept {
    return error::entropy_unavailable;
}

/**
 * The carver of a caller's workspace into the arrays of pointers the engines take, which wipes
 * the whole workspace when it is destroyed.
 *
 * Each array is aligned to `alignof(std::max_align_t)`, in the order the function's size
 * function lists them; an array of no elements takes no bytes and is `nullptr`.
 */
class secp256k1_workspace {
public:
    /**
     * Carves `lent_bytes`, from its first byte on.
     *
     * @param lent_bytes The caller's workspace.
     */
    explicit secp256k1_workspace(std::span<std::byte> lent_bytes) noexcept
        : lent_bytes_(lent_bytes) {}

    /** Not copyable: one carver wipes what it handed out. */
    secp256k1_workspace(secp256k1_workspace const&) = delete;
    /** Not copyable: one carver wipes what it handed out. */
    secp256k1_workspace& operator=(secp256k1_workspace const&) = delete;

    /**
     * Wipes the whole workspace: the arrays handed out, the padding before each, and the bytes
     * after the last, so that the workspace is zero when the function returns, wherever it
     * starts.
     */
    ~secp256k1_workspace() { secure::erase_secret(lent_bytes_); }

    /**
     * The next array of `element_count` elements of `T`, aligned to `alignof(std::max_align_t)`.
     *
     * @tparam T The element, a type with no constructor to run (a pointer).
     * @param element_count The number of elements.
     * @return The array; `nullptr` for no elements, or when the rest of the workspace is short.
     */
    template <class T>
    [[nodiscard]] T* take(std::size_t element_count) noexcept {
        static_assert(
            std::is_trivially_default_constructible_v<T> && std::is_trivially_destructible_v<T>,
            "the workspace holds arrays of pointers");
        if (element_count == 0) {
            return nullptr;
        }
        std::size_t const array_size = element_count * sizeof(T);
        void* array_start = lent_bytes_.data() + used_size_;
        std::size_t free_size = lent_bytes_.size() - used_size_;
        if (std::align(alignof(std::max_align_t), array_size, array_start, free_size) == nullptr) {
            return nullptr;
        }
        used_size_ =
            static_cast<std::size_t>(static_cast<std::byte*>(array_start) - lent_bytes_.data()) +
            array_size;
        // Bytes the caller lent give their storage to an array of pointers, an implicit-lifetime
        // type ([intro.object]): the array exists once it is written.
        return static_cast<T*>(array_start);
    }

private:
    std::span<std::byte> lent_bytes_;
    std::size_t used_size_ = 0;
};

/**
 * The 32-byte digest ECDSA over SHA-256 signs and verifies: a marker's digest, copied, or the
 * SHA-256 of a message.
 *
 * @tparam Input A message or `prehashed<32>`, which `check_input` has accepted.
 * @param signing_input The message or the marker.
 * @return The digest.
 */
template <class Input>
[[nodiscard]] std::array<std::uint8_t, 32> secp256k1_digest(Input const& signing_input) noexcept {
    if constexpr (is_prehashed_v<Input>) {
        std::array<std::uint8_t, 32> digest_bytes{};
        std::ranges::copy(signing_input.digest, digest_bytes.begin());
        return digest_bytes;
    } else {
        return sha256_of(message_bytes(signing_input));
    }
}

/**
 * The 32-byte digest Ethereum's recoverable ECDSA signs and recovers from: a marker's digest,
 * copied, or the Keccak-256 of a message (webcpp::hash's `keccak_256`, the original padding,
 * never SHA3-256), which needs XKCP: without `/third_party//xkcp`, a message stops the build.
 *
 * @tparam Input A message or `prehashed<32>`, which `check_input` has accepted.
 * @param signing_input The message or the marker.
 * @return The digest.
 */
template <class Input>
[[nodiscard]] std::array<std::uint8_t, 32> secp256k1_keccak_digest(
    Input const& signing_input) noexcept {
    std::array<std::uint8_t, 32> digest_bytes{};
    if constexpr (is_prehashed_v<Input>) {
        std::ranges::copy(signing_input.digest, digest_bytes.begin());
    } else {
#ifdef WEBCPP_HASH_HAS_XKCP
        auto const bytes_of_message = message_bytes(signing_input);
        ::webcpp::hash::keccak_256 keccak_hasher;
        keccak_hasher.update(bytes_of_message.data(), bytes_of_message.size());
        static_assert(
            std::is_same_v<::webcpp::hash::keccak_256::result_type, boost::hash2::digest<32>>);
        auto const hash_result = keccak_hasher.result();
        std::copy_n(hash_result.data(), digest_bytes.size(), digest_bytes.begin());
#else
        static_assert(refused_v<Input>,
                      "webcpp::crypto: crypto::signing_schemes::ecdsa_keccak256_recoverable hashes "
                      "a message with webcpp::hash's keccak_256, which needs XKCP: add "
                      "/third_party//xkcp to the program's Jamfile, or sign "
                      "crypto::signing_schemes::prehashed{digest}.");
#endif
    }
    return digest_bytes;
}

/**
 * The refusal of `Backend` by a function of the secp256k1 family `Family`: empty for
 * libsecp256k1, the families' one backend; for any other, a specialisation per family whose body
 * is the family's generated refusal (`detail/capabilities.hpp`, design D33), which names the
 * backends that have the family. The engines of secp256k1 have no primary to refuse, so the
 * refusal is reached here, where `secp256k1_refuses_others` instantiates it. The generated macro
 * cannot stand bare in a function: for libsecp256k1 itself it asserts both "linked" and "not
 * linked", so it always fails there; in an engine's primary template, reached only for another
 * backend, that is right.
 *
 * @tparam Family The family's tag, `families::secp256k1` or one of its modules'.
 * @tparam Backend The backend a function or the key pair names.
 * @tparam Accepted Whether the family has `Backend` on this target: `family_lacks_backend_v`
 * false, the one predicate of every key-pair family WebCrypto lacks (review 11 fix 4).
 */
template <class Family, class Backend, bool Accepted = !family_lacks_backend_v<Family, Backend>>
struct secp256k1_refusal {};

/**
 * The refusal of a backend other than libsecp256k1 by the family `families::secp256k1`: the key
 * pair and the functions of `curves/secp256k1.hpp`, `tweak.hpp` and `formats.hpp`.
 *
 * @tparam Backend The backend named.
 */
template <class Backend>
struct secp256k1_refusal<families::secp256k1, Backend, false> {
    WEBCPP_CRYPTO_DETAIL_REFUSE_SECP256K1(Backend);
};

/**
 * True: reading it instantiates `secp256k1_refusal<Family, Backend>`, which stops the build with
 * the family's generated refusal where `Backend` is not libsecp256k1. A function's
 * `static_assert` of it is the family's one refusal, with no second message of its own.
 *
 * @tparam Family The family's tag.
 * @tparam Backend The backend a function or the key pair names.
 */
template <class Family, class Backend>
inline constexpr bool secp256k1_refuses_others = sizeof(secp256k1_refusal<Family, Backend>) != 0;

/**
 * The refusal of a secp256k1 key pair's backend other than libsecp256k1 (detail::keypair_refusal).
 *
 * @tparam Backend The backend.
 */
template <class Backend>
struct keypair_refusal<curves::secp256k1::basic_keypair<Backend>> {
    /** The family's refusal, asserting where it is instantiated. */
    using type = secp256k1_refusal<families::secp256k1, Backend, false>;
};

inline bool secp256k1_ecdsa_signature_tag::is_low_s(
    std::span<std::uint8_t const, 64> signature_bytes) noexcept {
    secure::timing_guard const timing_scope;
    return secp256k1_ecdsa_engine::is_low_s(signature_bytes);
}

inline boost::system::result<std::array<std::uint8_t, 64>> secp256k1_ecdsa_signature_tag::low_s(
    std::span<std::uint8_t const, 64> signature_bytes) noexcept {
    secure::timing_guard const timing_scope;
    std::array<std::uint8_t, 64> low_bytes{};
    bool was_high = false;
    if (!secp256k1_ecdsa_engine::low_s(signature_bytes, low_bytes, was_high)) {
        return error::invalid_signature;
    }
    return low_bytes;
}

inline bool secp256k1_recoverable_signature_tag::is_low_s(
    std::span<std::uint8_t const, 65> signature_bytes) noexcept {
    secure::timing_guard const timing_scope;
    if (signature_bytes[64] > 3) {
        return false;
    }
    return secp256k1_ecdsa_engine::is_low_s(signature_bytes.first<64>());
}

inline boost::system::result<std::array<std::uint8_t, 65>>
secp256k1_recoverable_signature_tag::low_s(
    std::span<std::uint8_t const, 65> signature_bytes) noexcept {
    secure::timing_guard const timing_scope;
    if (signature_bytes[64] > 3) {
        return error::invalid_signature;
    }
    std::array<std::uint8_t, 64> compact_bytes{};
    bool was_high = false;
    if (!secp256k1_ecdsa_engine::low_s(signature_bytes.first<64>(), compact_bytes, was_high)) {
        return error::invalid_signature;
    }
    std::array<std::uint8_t, 65> low_bytes{};
    std::ranges::copy(compact_bytes, low_bytes.begin());
    // n - s is the other s of the same signature: R's y flips with it, and so does the id's parity.
    low_bytes[64] =
        was_high ? static_cast<std::uint8_t>(signature_bytes[64] ^ 1U) : signature_bytes[64];
    return low_bytes;
}

/**
 * Verifies a BIP340 signature against an x-only key already parsed: the end of every verification
 * of `schnorr`, whose public functions hold the guard.
 *
 * @param signature_bytes 64 bytes.
 * @param message_bytes The signed message, as given.
 * @param xonly_key The signer's x-only key.
 * @return Nothing; `invalid_signature`.
 */
[[nodiscard]] inline boost::system::result<void> secp256k1_verify_schnorr(
    std::span<std::uint8_t const, 64> signature_bytes, std::span<std::uint8_t const> message_bytes,
    secp256k1_xonly_point const& xonly_key) noexcept {
    if (!secp256k1_schnorr_engine::verify(xonly_key, message_bytes, signature_bytes)) {
        return error::invalid_signature;
    }
    return {};
}

/**
 * Verifies a BIP340 signature against a public key's point, through its x-only form: the work
 * of `public_key::verify` and of `crypto::verify` of
 * `schnorr` against the typed key, which hold the guard.
 *
 * @tparam Backend The backend, libsecp256k1.
 * @tparam Input A message; anything else stops the build.
 * @param signature_bytes The signature's 64 bytes.
 * @param message_input The signed message, as given.
 * @param point_value The signer's point.
 * @return Nothing; `invalid_signature` for a signature that does not verify.
 */
template <class Backend, class Input>
[[nodiscard]] boost::system::result<void> secp256k1_verify_schnorr_key(
    std::span<std::uint8_t const, 64> signature_bytes, Input const& message_input,
    secp256k1_point const& point_value) noexcept {
    check_input<signing_schemes::schnorr_t, Input, Backend>();
    if constexpr (input_valid_v<signing_schemes::schnorr_t, Input, Backend>) {
        auto const bytes_of_message = message_bytes(message_input);
        secp256k1_xonly_point xonly_key{};
        secp256k1_point_engine::to_xonly(point_value, xonly_key);
        return secp256k1_verify_schnorr(signature_bytes, bytes_of_message, xonly_key);
    } else {
        // Never compiled into a program: check_input stopped the build.
        return error::invalid_signature;
    }
}

/**
 * Verifies a BIP340 signature against an x-only key: the work of `xonly_public_key::verify` and of
 * `crypto::verify` of `schnorr` against the x-only key, which hold the guard.
 *
 * @tparam Backend The backend, libsecp256k1.
 * @tparam Input A message; anything else stops the build.
 * @param signature_bytes The signature's 64 bytes.
 * @param message_input The signed message, as given.
 * @param xonly_key The signer's x-only key, valid.
 * @return Nothing; `invalid_signature` for a signature that does not verify.
 */
template <class Backend, class Input>
[[nodiscard]] boost::system::result<void> secp256k1_verify_schnorr_xonly(
    std::span<std::uint8_t const, 64> signature_bytes, Input const& message_input,
    secp256k1_xonly_point const& xonly_key) noexcept {
    check_input<signing_schemes::schnorr_t, Input, Backend>();
    if constexpr (input_valid_v<signing_schemes::schnorr_t, Input, Backend>) {
        auto const bytes_of_message = message_bytes(message_input);
        return secp256k1_verify_schnorr(signature_bytes, bytes_of_message, xonly_key);
    } else {
        // Never compiled into a program: check_input stopped the build.
        return error::invalid_signature;
    }
}

/**
 * Verifies an ECDSA signature over SHA-256 against a public key's point: the work of
 * `public_key::verify` and of `crypto::verify` of `ecdsa_sha256`, which hold the guard.
 *
 * @tparam Backend The backend, libsecp256k1.
 * @tparam Input A message or `crypto::signing_schemes::prehashed<32>`; anything else stops the
 * build.
 * @param signature_bytes The signature's 64 bytes, r then s.
 * @param signing_input The signed message, hashed with SHA-256 here, or the marker of its digest.
 * @param point_value The signer's point.
 * @return Nothing; `invalid_signature` for an r or an s not below the group order, a high S, or a
 * signature that does not verify.
 */
template <class Backend, class Input>
[[nodiscard]] boost::system::result<void> secp256k1_verify_ecdsa(
    std::span<std::uint8_t const, 64> signature_bytes, Input const& signing_input,
    secp256k1_point const& point_value) noexcept {
    check_input<signing_schemes::ecdsa_sha256_t, Input, Backend>();
    if constexpr (input_valid_v<signing_schemes::ecdsa_sha256_t, Input, Backend>) {
        auto const digest_bytes = secp256k1_digest(signing_input);
        if (!secp256k1_ecdsa_engine::verify(point_value, digest_bytes, signature_bytes)) {
            return error::invalid_signature;
        }
        return {};
    } else {
        // Never compiled into a program: check_input stopped the build.
        return error::invalid_signature;
    }
}

}  // namespace webcpp::crypto::detail

namespace webcpp::crypto::curves::secp256k1 {

/**
 * A secp256k1 ECDSA signature, 64 bytes, r then s: what
 * `sign(crypto::signing_schemes::ecdsa_sha256, ...)` gives and
 * `crypto::verify(crypto::signing_schemes::ecdsa_sha256, ...)` takes.
 *
 * Each of r and s is 32 bytes big-endian (libsecp256k1's compact form). `from_bytes` checks the
 * size alone; whether r and s are in range, and s low, is verification's and `low_s()`'s
 * judgment.
 */
using ecdsa_signature = detail::basic_signature<detail::secp256k1_ecdsa_signature_tag, 64>;

/**
 * A secp256k1 recoverable ECDSA signature, 65 bytes, r, s and the recovery id: what `sign` gives
 * with `crypto::signing_schemes::ecdsa_sha256_recoverable` and with
 * `crypto::signing_schemes::ecdsa_keccak256_recoverable`, and what `recover` takes, under the
 * scheme that signed it (design R20).
 *
 * `recovery_id()` reads its last byte. `from_bytes` checks the size alone; `recover` refuses an id
 * above 3.
 */
using recoverable_signature =
    detail::basic_signature<detail::secp256k1_recoverable_signature_tag, 65>;

/**
 * A BIP340 Schnorr signature, 64 bytes, R's x then s: what `sign` gives under
 * `crypto::signing_schemes::schnorr` and `crypto::verify` of that scheme takes.
 *
 * `from_bytes` checks the size alone.
 */
using schnorr_signature = detail::basic_signature<detail::secp256k1_schnorr_signature_tag, 64>;

/**
 * Memory a caller lends to a function over many keys, nonces or outputs, for libsecp256k1's
 * arrays of pointers, which crypto builds there and allocates nowhere.
 *
 * Each such function has a `*_workspace_size` that says how many bytes it needs, and wipes the
 * bytes before it returns; a short workspace is `invalid_input_size`, never an allocation.
 *
 * Tip: `alignas(std::max_align_t) std::array<std::byte, N>` on the stack, or a vector the
 * program owns.
 */
using workspace = std::span<std::byte>;

/** The two SEC1 encodings of a point. */
enum class point_form {
    /** 33 bytes: 02 or 03 by the parity of y, then x; Bitcoin's form. */
    compressed,
    /** 65 bytes: 04, x, y; Ethereum's form, and OpenSSL's default. */
    uncompressed,
};

/**
 * The size of a point in `Form`: 33 for the compressed form, 65 for the uncompressed one.
 *
 * @tparam Form The SEC1 form.
 */
template <point_form Form>
inline constexpr std::size_t point_size = 33;

/** The size of an uncompressed point: 65. */
template <>
inline constexpr std::size_t point_size<point_form::uncompressed> = 65;

/** The size of a recoverable signature: r, s, then the recovery id. */
inline constexpr std::size_t recoverable_signature_size = 65;

struct tweaked_xonly_key;

/**
 * A BIP340 x-only public key: the point of even y whose x is its 32 bytes (libsecp256k1's
 * `secp256k1_xonly_pubkey`), which `crypto::verify` of `crypto::signing_schemes::schnorr` takes, as
 * a taproot output key, a Nostr key and MuSig2's aggregate key are (design D12).
 *
 * It holds nothing secret and is copied freely. It has no default constructor: libsecp256k1 aborts
 * on an unset key, so every value is a valid key (design R30), made only by `from_bytes`, a public
 * key's `xonly()`, a key pair's `xonly_public_key()`, MuSig2's `aggregate_key::xonly_public_key()`
 * and `tweak_add`.
 */
class xonly_public_key {
public:
    /** The size of the key, in bytes. */
    static constexpr std::size_t size = 32;

    /**
     * Makes an x-only key from its 32 bytes, BIP340's lift_x: the point of even y whose x they
     * are.
     *
     * @tparam Backend The backend, `backends::secp256k1`.
     * @param key_bytes 32 bytes, big-endian x.
     * @return The key; `invalid_public_key` for another size, or for 32 bytes that are no point's
     * x (not below p, or whose x^3 + 7 is not a square).
     */
    template <class Backend = default_backend_t<families::secp256k1>>
    [[nodiscard]] static boost::system::result<xonly_public_key> from_bytes(
        std::span<std::uint8_t const> key_bytes) noexcept {
        secure::timing_guard const timing_scope;
        static_assert(
            webcpp::crypto::detail::secp256k1_refuses_others<families::secp256k1, Backend>);
        if (key_bytes.size() != size) {
            return error::invalid_public_key;
        }
        webcpp::crypto::detail::secp256k1_xonly_point parsed_key{};
        if (!webcpp::crypto::detail::secp256k1_point_engine::parse_xonly(key_bytes.first<size>(),
                                                                         parsed_key)) {
            return error::invalid_public_key;
        }
        return xonly_public_key(parsed_key);
    }

    /**
     * The key's 32 bytes, x big-endian, as BIP340 serializes it.
     *
     * @return 32 bytes.
     */
    [[nodiscard]] std::array<std::uint8_t, 32> bytes() const noexcept {
        secure::timing_guard const timing_scope;
        std::array<std::uint8_t, 32> output_bytes{};
        webcpp::crypto::detail::secp256k1_point_engine::serialize_xonly(native_value_,
                                                                        output_bytes);
        return output_bytes;
    }

    /**
     * Encodes the x-only key in `format`, as `codecs::encode(format, key)` does.
     *
     * The formats are `formats::raw` and `formats::raw(formats::xonly)`, its 32 bytes, as BIP340
     * serializes it. Defined by `<webcpp/crypto/curves/secp256k1/formats.hpp>`: without it, the
     * call is the compiler's "deduced return type used before it is defined".
     *
     * @tparam Format The format's type.
     * @param format The format.
     * @return What `codecs::encode(format, key)` returns.
     */
    template <class Format>
    [[nodiscard]] auto encode(Format const& format) const
        noexcept(detail::encode_is_noexcept<Format, xonly_public_key>());

    /**
     * Decodes an x-only key from `input` in `format`, as `codecs::decode<xonly_public_key>` does.
     *
     * Defined by `<webcpp/crypto/curves/secp256k1/formats.hpp>`, as `encode` is.
     *
     * @tparam Format The format's type.
     * @tparam Input The input's type: bytes, or a text for a PEM.
     * @param format The format.
     * @param input The encoding.
     * @return What `codecs::decode<xonly_public_key>(format, input)` returns.
     */
    template <class Format, class Input>
    [[nodiscard]] static auto decode(Format const& format, Input const& input) noexcept(
        detail::decode_is_noexcept<xonly_public_key, Format, Input>());

    /**
     * Ordered as their 32 bytes are (`secp256k1_xonly_pubkey_cmp`).
     *
     * @param left_key A key.
     * @param right_key Another key.
     * @return The order of their bytes.
     */
    [[nodiscard]] friend std::strong_ordering operator<=>(
        xonly_public_key const& left_key, xonly_public_key const& right_key) noexcept {
        secure::timing_guard const timing_scope;
        return compare(left_key, right_key) <=> 0;
    }

    /**
     * Equal when their 32 bytes are.
     *
     * @param left_key A key.
     * @param right_key Another key.
     * @return Whether they are the same key.
     */
    [[nodiscard]] friend bool operator==(xonly_public_key const& left_key,
                                         xonly_public_key const& right_key) noexcept {
        secure::timing_guard const timing_scope;
        return compare(left_key, right_key) == 0;
    }

    /**
     * Verifies a BIP340 signature with this key under `crypto::verification_policies::canonical`,
     * BIP340's verification: `crypto::verify(crypto::signing_schemes::schnorr,
     * crypto::verification_policies::canonical, signature_value, message_input, key)`, of which
     * it is the member form, with the same work and results, with libsecp256k1's static context,
     * which allocates nothing.
     *
     * @tparam Backend The backend, `backends::secp256k1`, the only one; another stops the build.
     * @tparam Signature `curves::secp256k1::schnorr_signature`; another type, bytes included, stops
     * the build.
     * @tparam Input A message, bytes that convert to `std::span<std::uint8_t const>`, of any size,
     * empty included; a `crypto::signing_schemes::prehashed` marker, or anything else, stops the
     * build.
     * @param signing_scheme `crypto::signing_schemes::schnorr`.
     * @param verification_policy `crypto::verification_policies::canonical`.
     * @param signature_value The signature; 64 bytes from a peer are made into one by
     * `curves::secp256k1::schnorr_signature::from_bytes`.
     * @param message_input The signed message, as given.
     * @return Nothing; `invalid_signature` for a signature that does not verify.
     */
    template <class Backend = default_backend_t<families::secp256k1>, class Signature, class Input>
    [[nodiscard]] boost::system::result<void> verify(
        [[maybe_unused]] signing_schemes::schnorr_t signing_scheme,
        [[maybe_unused]] verification_policies::canonical_t verification_policy,
        Signature const& signature_value, Input const& message_input) const noexcept {
        secure::timing_guard const timing_scope;
        static_assert(
            webcpp::crypto::detail::secp256k1_refuses_others<families::secp256k1, Backend>);
        return webcpp::crypto::detail::secp256k1_verify_schnorr_xonly<Backend>(
            webcpp::crypto::detail::checked_signature_bytes<schnorr_signature,
                                                            signing_schemes::schnorr_t>(
                signature_value),
            message_input, native_value_);
    }

    /**
     * Stops the build: a `verify` of `crypto::signing_schemes::schnorr` under a policy BIP340 does
     * not take (`any_s`, `low_s_only`); the message names the one it takes,
     * `crypto::verification_policies::canonical` (design D9, owner decision 17).
     *
     * @tparam Backend The backend.
     * @tparam Policy A verification policy other than `canonical_t`.
     * @tparam Signature The signature's type.
     * @tparam Input The input's type.
     * @param signing_scheme `crypto::signing_schemes::schnorr`.
     * @param verification_policy The policy.
     * @param signature_value The signature.
     * @param message_input The message.
     * @return Never: the call does not compile.
     */
    template <class Backend = default_backend_t<families::secp256k1>, class Policy, class Signature,
              class Input>
        requires(webcpp::crypto::detail::is_policy_v<Policy> &&
                 !std::is_same_v<Policy, verification_policies::canonical_t>)
    [[nodiscard]] boost::system::result<void> verify(
        [[maybe_unused]] signing_schemes::schnorr_t signing_scheme,
        [[maybe_unused]] Policy verification_policy,
        [[maybe_unused]] Signature const& signature_value,
        [[maybe_unused]] Input const& message_input) const noexcept {
        static_cast<void>(webcpp::crypto::detail::check_policy<Policy, signing_schemes::schnorr_t,
                                                               xonly_public_key>());
        return error::invalid_signature;
    }

    /**
     * Stops the build: a `verify` of the arity before the verification policies,
     * `key.verify(scheme, signature, input)`, with no policy after the scheme; the message names
     * the policy of the scheme, `crypto::verification_policies::canonical`.
     *
     * @tparam Backend The backend.
     * @tparam Scheme A scheme tag.
     * @tparam Signature The signature's type, which is no policy.
     * @tparam Input The input's type.
     * @param signing_scheme The scheme.
     * @param signature_value The signature.
     * @param signing_input The message.
     * @return Never: the call does not compile.
     */
    template <class Backend = default_backend_t<families::secp256k1>, class Scheme, class Signature,
              class Input>
        requires(webcpp::crypto::detail::is_scheme_v<Scheme> &&
                 !webcpp::crypto::detail::is_policy_v<Signature>)
    [[nodiscard]] boost::system::result<void> verify(
        [[maybe_unused]] Scheme signing_scheme, [[maybe_unused]] Signature const& signature_value,
        [[maybe_unused]] Input const& signing_input) const noexcept {
        webcpp::crypto::detail::refuse_missing_policy<Scheme, xonly_public_key>();
        return error::invalid_signature;
    }

    /**
     * Tweaks this key by a 32-byte tweak t: the x-only key of P + t*G and the parity of its y
     * (`secp256k1_xonly_pubkey_tweak_add`, then `secp256k1_xonly_pubkey_from_pubkey`), with
     * libsecp256k1's static context, which allocates nothing; BIP341's output key of an internal
     * key, its tweak the caller's (`tagged_hash("TapTweak", ...)`).
     *
     * @tparam Backend The backend, `backends::secp256k1`.
     * @param tweak_bytes The 32-byte tweak, a big-endian scalar.
     * @return The tweaked key and its parity; `invalid_secret_key` for a tweak not below the group
     * order, or one that gives no key (negligible, but checked).
     */
    template <class Backend = default_backend_t<families::secp256k1>>
    [[nodiscard]] boost::system::result<tweaked_xonly_key> tweak_add(
        std::span<std::uint8_t const, 32> tweak_bytes) const noexcept;

    /**
     * Whether `tweaked` is this key tweaked by `tweak_bytes`, its parity included
     * (`secp256k1_xonly_pubkey_tweak_add_check`), with libsecp256k1's static context, which
     * allocates nothing: a taproot output key checked against its internal key.
     *
     * @tparam Backend The backend, `backends::secp256k1`.
     * @param tweak_bytes The 32-byte tweak, a big-endian scalar.
     * @param tweaked The tweaked key and its parity, as `tweak_add` gives them.
     * @return Nothing; `invalid_public_key` when `tweaked` is not this key tweaked by
     * `tweak_bytes` with that parity, a tweak not below the group order included.
     */
    template <class Backend = default_backend_t<families::secp256k1>>
    [[nodiscard]] boost::system::result<void> verify_tweak(
        std::span<std::uint8_t const, 32> tweak_bytes,
        tweaked_xonly_key const& tweaked) const noexcept;

private:
    friend struct webcpp::crypto::detail::secp256k1_access;

    /**
     * The key an engine wrote.
     *
     * @param native_key A valid key.
     */
    explicit xonly_public_key(
        webcpp::crypto::detail::secp256k1_xonly_point const& native_key) noexcept
        : native_value_(native_key) {}

    /**
     * The engine's comparison of two keys, which reads them as their 32 bytes.
     *
     * @return Negative, zero or positive, as `memcmp`.
     */
    [[nodiscard]] static int compare(xonly_public_key const& left_key,
                                     xonly_public_key const& right_key) noexcept {
        return webcpp::crypto::detail::secp256k1_point_engine::compare_xonly(
            left_key.native_value_, right_key.native_value_);
    }

    webcpp::crypto::detail::secp256k1_xonly_point native_value_;
};

/** An x-only key tweaked by `xonly_public_key::tweak_add`: the key and the parity of its y. */
struct tweaked_xonly_key {
    /** The tweaked x-only key. */
    xonly_public_key key;
    /** 0 when the tweaked point's y is even, 1 when it is odd. */
    int parity;
};

template <class Backend>
boost::system::result<tweaked_xonly_key> xonly_public_key::tweak_add(
    std::span<std::uint8_t const, 32> tweak_bytes) const noexcept {
    secure::timing_guard const timing_scope;
    static_assert(webcpp::crypto::detail::secp256k1_refuses_others<families::secp256k1, Backend>);
    using tweak_engine = webcpp::crypto::detail::secp256k1_engine_of<
        webcpp::crypto::detail::backend::secp256k1_capabilities::tweak>;
    webcpp::crypto::detail::secp256k1_xonly_point tweaked_native{};
    int tweaked_parity = 0;
    if (!tweak_engine::xonly_add(native_value_, tweak_bytes, tweaked_native, tweaked_parity)) {
        return error::invalid_secret_key;
    }
    return tweaked_xonly_key{.key = xonly_public_key(tweaked_native), .parity = tweaked_parity};
}

template <class Backend>
boost::system::result<void> xonly_public_key::verify_tweak(
    std::span<std::uint8_t const, 32> tweak_bytes,
    tweaked_xonly_key const& tweaked) const noexcept {
    secure::timing_guard const timing_scope;
    static_assert(webcpp::crypto::detail::secp256k1_refuses_others<families::secp256k1, Backend>);
    using tweak_engine = webcpp::crypto::detail::secp256k1_engine_of<
        webcpp::crypto::detail::backend::secp256k1_capabilities::tweak>;
    if (!tweak_engine::xonly_check(native_value_, tweak_bytes, tweaked.key.native_value_,
                                   tweaked.parity)) {
        return error::invalid_public_key;
    }
    return {};
}

/**
 * A secp256k1 public key: a point on the curve, never the identity (libsecp256k1's
 * `secp256k1_pubkey`), which `crypto::verify` takes, of ECDSA and of Schnorr, and a key pair's
 * `agree` takes as its peer.
 *
 * It holds nothing secret and is copied freely; it is made only by `from_bytes` and by the
 * functions that return one (a key pair's `public_key()`, `recover`, the tweaks), so that it is
 * always valid. It gives its bytes in each of its SEC1 forms, `compressed()` (33, Bitcoin's) and
 * `uncompressed()` (65, Ethereum's), and its BIP340 x-only key, `xonly()`.
 */
class public_key {
public:
    /**
     * Makes a public key from SEC1 bytes, 33 with prefix 02 or 03, or 65 with prefix 04.
     *
     * X9.62's hybrid prefixes 06 and 07 are refused, as everywhere in crypto. The point is
     * checked: it is on the curve.
     *
     * @tparam Backend The backend, `backends::secp256k1`.
     * @param encoded_key The key, SEC1.
     * @return The key; `invalid_public_key` for any other length or prefix, or a point off the
     * curve.
     */
    template <class Backend = default_backend_t<families::secp256k1>>
    [[nodiscard]] static boost::system::result<public_key> from_bytes(
        std::span<std::uint8_t const> encoded_key) noexcept {
        secure::timing_guard const timing_scope;
        static_assert(
            webcpp::crypto::detail::secp256k1_refuses_others<families::secp256k1, Backend>);
        public_key made_key;
        if (!webcpp::crypto::detail::secp256k1_point_engine::parse(encoded_key,
                                                                   made_key.point_value_)) {
            return error::invalid_public_key;
        }
        return made_key;
    }

    /**
     * The key, SEC1 compressed: 02 or 03 by the parity of y, then x; Bitcoin's form.
     *
     * @return 33 bytes.
     */
    [[nodiscard]] std::array<std::uint8_t, point_size<point_form::compressed>> compressed()
        const noexcept {
        secure::timing_guard const timing_scope;
        return serialized<point_size<point_form::compressed>>();
    }

    /**
     * The key, SEC1 uncompressed: 04, x, y; Ethereum's form, and OpenSSL's default.
     *
     * @return 65 bytes.
     */
    [[nodiscard]] std::array<std::uint8_t, point_size<point_form::uncompressed>> uncompressed()
        const noexcept {
        secure::timing_guard const timing_scope;
        return serialized<point_size<point_form::uncompressed>>();
    }

    /**
     * The key's BIP340 x-only key, its x coordinate, which
     * `crypto::verify(crypto::signing_schemes::schnorr, ...)` takes as the key itself does; the
     * parity of y is dropped (`secp256k1_xonly_pubkey_from_pubkey`).
     *
     * @return The x-only key; its `bytes()` are the key's x, 32 bytes.
     */
    [[nodiscard]] xonly_public_key xonly() const noexcept {
        secure::timing_guard const timing_scope;
        webcpp::crypto::detail::secp256k1_xonly_point xonly_key{};
        webcpp::crypto::detail::secp256k1_point_engine::to_xonly(point_value_, xonly_key);
        return webcpp::crypto::detail::secp256k1_access::make_xonly_public_key(xonly_key);
    }

    /**
     * Encodes the key in `format`, as `codecs::encode(format, key)` does.
     *
     * The formats are `formats::raw`, the uncompressed point, 65 bytes (`raw(formats::compressed)`
     * 33, and `raw(formats::xonly)` 32, the x-only key's, which decodes into an `xonly_public_key`
     * alone), `formats::spki`, RFC 5480's 88 bytes (`spki(formats::compressed)` 56), and
     * `formats::pem(formats::spki)`, their PEM. Defined by
     * `<webcpp/crypto/curves/secp256k1/formats.hpp>`: without it, the call is the compiler's
     * "deduced return type used before it is defined".
     *
     * @tparam Format The format's type.
     * @param format The format.
     * @return What `codecs::encode(format, key)` returns.
     */
    template <class Format>
    [[nodiscard]] auto encode(Format const& format) const
        noexcept(detail::encode_is_noexcept<Format, public_key>());

    /**
     * Decodes a public key from `input` in `format`, as `codecs::decode<public_key>` does.
     *
     * Defined by `<webcpp/crypto/curves/secp256k1/formats.hpp>`, as `encode` is.
     *
     * @tparam Format The format's type.
     * @tparam Input The input's type: bytes, or a text for a PEM.
     * @param format The format.
     * @param input The encoding.
     * @return What `codecs::decode<public_key>(format, input)` returns.
     */
    template <class Format, class Input>
    [[nodiscard]] static auto decode(Format const& format, Input const& input) noexcept(
        detail::decode_is_noexcept<public_key, Format, Input>());

    /**
     * Verifies a signature with this key under a verification policy, of ECDSA over SHA-256 or of
     * BIP340's Schnorr (design R22, D9): `crypto::verify(signing_scheme, verification_policy,
     * signature_value, signing_input, key)`, of which it is the member form, with the same work,
     * results and refusals.
     *
     * ECDSA takes `crypto::verification_policies::low_s_only` alone, and refuses a high S, as
     * libsecp256k1 refuses it; Schnorr takes `crypto::verification_policies::canonical` and reads
     * the key's x-only form.
     *
     * @tparam Backend The backend, `backends::secp256k1`, the only one; another stops the build.
     * @tparam Scheme `crypto::signing_schemes::ecdsa_sha256_t` or
     * `crypto::signing_schemes::schnorr_t`; another scheme stops the build.
     * @tparam Policy `crypto::verification_policies::low_s_only_t` for ECDSA,
     * `crypto::verification_policies::canonical_t` for Schnorr; anything else stops the build.
     * @tparam Signature The scheme's signature type, `curves::secp256k1::ecdsa_signature` or
     * `curves::secp256k1::schnorr_signature`; another type, bytes included, stops the build.
     * @tparam Input A message, bytes that convert to `std::span<std::uint8_t const>`, of any size,
     * empty included; or, for ECDSA, `crypto::signing_schemes::prehashed<32>`; anything else stops
     * the build.
     * @param signing_scheme `crypto::signing_schemes::ecdsa_sha256` or
     * `crypto::signing_schemes::schnorr`.
     * @param verification_policy `crypto::verification_policies::low_s_only` for ECDSA,
     * `crypto::verification_policies::canonical` for Schnorr.
     * @param signature_value The signature: r then s for ECDSA, BIP340's signature for Schnorr;
     * bytes from a peer are made into one by its type's `from_bytes`.
     * @param signing_input For ECDSA, the message, hashed with SHA-256 inside the call, or
     * `crypto::signing_schemes::prehashed{digest}`; for Schnorr, the message itself.
     * @return Nothing; `invalid_signature` for an r or an s not below the group order, a high S,
     * or a signature that does not verify.
     */
    template <class Backend = default_backend_t<families::secp256k1>, class Scheme, class Policy,
              class Signature, class Input>
    [[nodiscard]] boost::system::result<void> verify([[maybe_unused]] Scheme signing_scheme,
                                                     [[maybe_unused]] Policy verification_policy,
                                                     Signature const& signature_value,
                                                     Input const& signing_input) const noexcept {
        secure::timing_guard const timing_scope;
        static_assert(
            webcpp::crypto::detail::secp256k1_refuses_others<families::secp256k1, Backend>);
        constexpr bool is_ecdsa = std::is_same_v<Scheme, signing_schemes::ecdsa_sha256_t>;
        constexpr bool is_schnorr = std::is_same_v<Scheme, signing_schemes::schnorr_t>;
        static_assert(
            is_ecdsa || is_schnorr,
            "webcpp::crypto: a secp256k1 public key verifies crypto::signing_schemes::ecdsa_sha256 "
            "or crypto::signing_schemes::schnorr; a "
            "crypto::signing_schemes::ecdsa_sha256_recoverable or a "
            "crypto::signing_schemes::ecdsa_keccak256_recoverable signature gives its key to "
            "curves::secp256k1::recover.");
        if constexpr (is_ecdsa || is_schnorr) {
            if constexpr (!webcpp::crypto::detail::check_policy<Policy, Scheme, public_key>()) {
                // Never compiled into a program: check_policy stopped the build.
                return error::invalid_signature;
            } else if constexpr (is_ecdsa) {
                return webcpp::crypto::detail::secp256k1_verify_ecdsa<Backend>(
                    webcpp::crypto::detail::checked_signature_bytes<
                        ecdsa_signature, signing_schemes::ecdsa_sha256_t>(signature_value),
                    signing_input, point_value_);
            } else {
                return webcpp::crypto::detail::secp256k1_verify_schnorr_key<Backend>(
                    webcpp::crypto::detail::checked_signature_bytes<schnorr_signature,
                                                                    signing_schemes::schnorr_t>(
                        signature_value),
                    signing_input, point_value_);
            }
        } else {
            // Never compiled into a program: an assertion above stopped the build.
            return error::invalid_signature;
        }
    }

    /**
     * Stops the build: a `verify` of the arity before the verification policies,
     * `key.verify(scheme, signature, input)`, with no policy after the scheme; the message names
     * the policy of the scheme on a secp256k1 key.
     *
     * @tparam Backend The backend.
     * @tparam Scheme A scheme tag.
     * @tparam Signature The signature's type, which is no policy.
     * @tparam Input The input's type.
     * @param signing_scheme The scheme.
     * @param signature_value The signature.
     * @param signing_input The message or the marker.
     * @return Never: the call does not compile.
     */
    template <class Backend = default_backend_t<families::secp256k1>, class Scheme, class Signature,
              class Input>
        requires(webcpp::crypto::detail::is_scheme_v<Scheme> &&
                 !webcpp::crypto::detail::is_policy_v<Signature>)
    [[nodiscard]] boost::system::result<void> verify(
        [[maybe_unused]] Scheme signing_scheme, [[maybe_unused]] Signature const& signature_value,
        [[maybe_unused]] Input const& signing_input) const noexcept {
        webcpp::crypto::detail::refuse_missing_policy<Scheme, public_key>();
        return error::invalid_signature;
    }

    /**
     * Equal when the points are equal.
     *
     * @param left_key A key.
     * @param right_key Another key.
     * @return Whether they are the same point.
     */
    [[nodiscard]] friend bool operator==(public_key const& left_key,
                                         public_key const& right_key) noexcept {
        secure::timing_guard const timing_scope;
        return compare(left_key, right_key) == 0;
    }

    /**
     * Ordered as their compressed encodings, BIP 327's KeySort (`secp256k1_ec_pubkey_cmp`).
     *
     * @param left_key A key.
     * @param right_key Another key.
     * @return The order of their compressed encodings, byte by byte.
     */
    [[nodiscard]] friend std::strong_ordering operator<=>(public_key const& left_key,
                                                          public_key const& right_key) noexcept {
        secure::timing_guard const timing_scope;
        return compare(left_key, right_key) <=> 0;
    }

private:
    friend struct webcpp::crypto::detail::secp256k1_access;

    public_key() noexcept = default;

    /**
     * The key in the SEC1 form of `N` bytes.
     *
     * @tparam N The form's size, 33 or 65.
     * @return `N` bytes.
     */
    template <std::size_t N>
    [[nodiscard]] std::array<std::uint8_t, N> serialized() const noexcept {
        std::array<std::uint8_t, N> output_bytes{};
        webcpp::crypto::detail::secp256k1_point_engine::serialize(point_value_, output_bytes);
        return output_bytes;
    }

    /**
     * The engine's comparison of two keys, which reads both as compressed encodings.
     *
     * @return Negative, zero or positive, as `memcmp`.
     */
    [[nodiscard]] static int compare(public_key const& left_key,
                                     public_key const& right_key) noexcept {
        return webcpp::crypto::detail::secp256k1_point_engine::compare(left_key.point_value_,
                                                                       right_key.point_value_);
    }

    webcpp::crypto::detail::secp256k1_point point_value_{};
};

/**
 * A secp256k1 key pair on libsecp256k1, with a signing context of its own in the resource it
 * is given, randomised from the random device as libsecp256k1 recommends.
 *
 * @tparam Backend `backends::secp256k1`, its only backend.
 */
template <class Backend = default_backend_t<families::secp256k1>>
class basic_keypair {
    // On a backend secp256k1 lacks (detail::family_lacks_backend_v, the predicate
    // detail::family_refuses_backend_v is generated from) the family's refusal, naming
    // libsecp256k1, stops the build where the key pair is named; an asynchronous function given
    // one instantiates the same type (detail::keypair_refusal).
    static_assert(
        sizeof(std::conditional_t<
               webcpp::crypto::detail::family_lacks_backend_v<families::secp256k1, Backend>,
               typename webcpp::crypto::detail::keypair_refusal<basic_keypair>::type, char>) != 0);

public:
    /** The backend. */
    using backend_type = Backend;
    /** The family of the capability table, `families::secp256k1`, which `supports_v` reads. */
    using family_type = families::secp256k1;
    /** The algorithm of the capability table: the family's own tag, its one algorithm. */
    using name_type = families::secp256k1;
    /** The public key's type, which `crypto::verify` and `agree` take. */
    using public_key_type = ::webcpp::crypto::curves::secp256k1::public_key;
    /** The x-only key's type, BIP340's, which `xonly_public_key()` gives. */
    using xonly_public_key_type = ::webcpp::crypto::curves::secp256k1::xonly_public_key;
    /** The size of the secret key, which `from_secret` takes and `secret()` gives. */
    static constexpr std::size_t secret_key_size = 32;
    /** The most draws `generate` makes: 32 bytes that are not a secret key are drawn again. */
    static constexpr int max_draws = 4;

    /**
     * Makes a key pair from a secret key, as a program that kept `secret()` loads it again.
     *
     * @param secret_bytes 32 bytes, not zero and below the group order.
     * @param memory_resource The resource of the signing context, the one allocation; it must
     * outlive the key pair.
     * @return The key pair; `invalid_key_size`; `invalid_secret_key`;
     * `entropy_unavailable`, also where there is no generator at all (an Emscripten audio
     * worklet), whatever the generator's own error; `backend_failure`, should libsecp256k1 refuse
     * the context's randomisation or the key pair after the secret's check, which v0.8.0 does not
     * (its `secp256k1_context_randomize` fails only on the static context, and
     * `secp256k1_keypair_create` only on a secret `secp256k1_ec_seckey_verify` refuses). A
     * failed allocation is the resource's to report; the seed is wiped then too.
     */
    [[nodiscard]] static boost::system::result<basic_keypair> from_secret(
        std::span<std::uint8_t const> secret_bytes,
        std::pmr::memory_resource* memory_resource = std::pmr::get_default_resource()) {
        secure::timing_guard const timing_scope;
        if (secret_bytes.size() != secret_key_size) {
            return error::invalid_key_size;
        }
        auto const checked_secret = secret_bytes.first<secret_key_size>();
        if (!key_engine::valid_secret(checked_secret)) {
            return error::invalid_secret_key;
        }
        webcpp::crypto::detail::secp256k1_secret context_seed;
        auto const seed_result =
            random_device().fill(context_seed.bytes);  // lint-world: the context's seed
        if (!seed_result) {
            return webcpp::crypto::detail::secp256k1_seed_error(seed_result.error());
        }
        basic_keypair made_object;
        made_object.memory_ = memory_resource;
        // The one allocation, the public layer's (design D2): an engine never allocates.
        made_object.storage_ =
            memory_resource->allocate(key_engine::context_size(), alignof(std::max_align_t));
        if (!key_engine::start(made_object.state_, made_object.storage_, context_seed.bytes) ||
            !key_engine::import_secret(made_object.state_, checked_secret)) {
            return error::backend_failure;
        }
        made_object.keyed_ = true;
        return made_object;
    }

    /**
     * Generates a key pair from the system's source: draws a 32-byte secret key from the system's
     * generator and makes the key pair from it, drawing again when the 32 bytes are not a
     * secret key (zero or not below the group order, which happens with a probability near
     * 2^-128), at most `max_draws` (four) draws in all.
     *
     * @param memory_resource The resource of the signing context, the one allocation; it must
     * outlive the key pair.
     * @return The key pair; `entropy_unavailable` when the system's generator fails, there is
     * none, or four draws were not a secret key; `backend_failure` as `from_secret` returns it.
     */
    [[nodiscard]] static boost::system::result<basic_keypair> generate(
        std::pmr::memory_resource* memory_resource = std::pmr::get_default_resource()) {
        secure::timing_guard const timing_scope;
        for (int draw_count = 0; draw_count < max_draws; ++draw_count) {
            secure::secret<secret_key_size> secret_key;
            auto const entropy_drawn =
                random_device().fill(secret_key.writable());  // lint-world: the secret key
            if (!entropy_drawn) {
                // The generator's not_supported (an Emscripten audio worklet) is the same
                // failure for a key pair: one error to handle.
                return error::entropy_unavailable;
            }
            auto made_pair = from_secret(secret_key.bytes(), memory_resource);
            if (made_pair || made_pair.error() != error::invalid_secret_key) {
                return made_pair;
            }
        }
        return error::entropy_unavailable;
    }

    /**
     * Moves the key pair and its context; the source is wiped and empty.
     *
     * @param moved_source The source, empty afterwards.
     */
    basic_keypair(basic_keypair&& moved_source) noexcept
        : memory_(moved_source.memory_),
          storage_(std::exchange(moved_source.storage_, nullptr)),
          keyed_(std::exchange(moved_source.keyed_, false)) {
        key_engine::move(state_, moved_source.state_);
    }

    /**
     * Moves over this key pair, which is wiped and gives its context back first.
     *
     * @param moved_source The source, empty afterwards.
     * @return This key pair.
     */
    basic_keypair& operator=(basic_keypair&& moved_source) noexcept {
        if (this != &moved_source) {
            release();
            memory_ = moved_source.memory_;
            storage_ = std::exchange(moved_source.storage_, nullptr);
            keyed_ = std::exchange(moved_source.keyed_, false);
            key_engine::move(state_, moved_source.state_);
        }
        return *this;
    }

    /** Not copyable: a key pair's secret and context have one owner. */
    basic_keypair(basic_keypair const&) = delete;
    /** Not copyable: a key pair's secret and context have one owner. */
    basic_keypair& operator=(basic_keypair const&) = delete;

    /** Wipes the key pair and gives the context back to its resource. */
    ~basic_keypair() { release(); }

    /**
     * The public key, which `crypto::verify` takes, and `agree` as a peer's; its `compressed()`,
     * `uncompressed()` and `xonly()` give its bytes.
     *
     * @return The public key; `invalid_state` moved from.
     */
    [[nodiscard]] boost::system::result<public_key_type> public_key() const noexcept {
        secure::timing_guard const timing_scope;
        if (!keyed_) {
            return error::invalid_state;
        }
        using access = webcpp::crypto::detail::secp256k1_access;
        public_key_type made_key = access::make_public_key();
        key_engine::public_point(state_, access::point(made_key));
        return made_key;
    }

    /**
     * The key pair's BIP340 x-only key (`secp256k1_keypair_xonly_pub`), which a Schnorr signature
     * of the key pair verifies under: `public_key()->xonly()`.
     *
     * @return The x-only key; `invalid_state` moved from.
     */
    [[nodiscard]] boost::system::result<xonly_public_key_type> xonly_public_key() const noexcept {
        secure::timing_guard const timing_scope;
        if (!keyed_) {
            return error::invalid_state;
        }
        webcpp::crypto::detail::secp256k1_xonly_point xonly_key{};
        int key_parity = 0;
        key_engine::xonly_key(state_, xonly_key, key_parity);
        return webcpp::crypto::detail::secp256k1_access::make_xonly_public_key(xonly_key);
    }

    /**
     * The parity of the y of the key pair's public key (`secp256k1_keypair_xonly_pub`), which the
     * x-only key drops: what BIP341's control block and `tweaked_xonly_key::parity` carry.
     *
     * @return 0 when y is even, 1 when it is odd; `invalid_state` moved from.
     */
    [[nodiscard]] boost::system::result<int> xonly_parity() const noexcept {
        secure::timing_guard const timing_scope;
        if (!keyed_) {
            return error::invalid_state;
        }
        webcpp::crypto::detail::secp256k1_xonly_point xonly_key{};
        int key_parity = 0;
        key_engine::xonly_key(state_, xonly_key, key_parity);
        return key_parity;
    }

    /**
     * The secret key (`secp256k1_keypair_sec`), for a program that keeps the key pair and makes it
     * again with `from_secret`, or exports it.
     *
     * @return 32 secret bytes, big-endian; `invalid_state` moved from.
     */
    [[nodiscard]] boost::system::result<secure::secret<secret_key_size>> secret() const noexcept {
        secure::timing_guard const timing_scope;
        if (!keyed_) {
            return error::invalid_state;
        }
        secure::secret<secret_key_size> secret_key;
        if (auto const exported = key_engine::export_secret(state_, secret_key.writable());
            !exported) {
            return exported.error();
        }
        return secret_key;
    }

    /**
     * Encodes the key pair in `format`, as `codecs::encode(format, key_pair)` does.
     *
     * The formats are `formats::raw`, its secret key, 32 bytes, `formats::pkcs8`, 135 bytes, and
     * `formats::pem(formats::pkcs8)`, private formats each. Defined by
     * `<webcpp/crypto/curves/secp256k1/formats.hpp>`: without it, the call is the compiler's
     * "deduced return type used before it is defined". A key pair decoded takes its signing context
     * from `std::pmr::get_default_resource()`, as `from_secret` without a resource does, whose
     * allocation may throw: `decode` is not `noexcept`.
     *
     * @tparam Format The format's type.
     * @param format The format.
     * @return What `codecs::encode(format, key_pair)` returns.
     */
    template <class Format>
    [[nodiscard]] auto encode(Format const& format) const
        noexcept(detail::encode_is_noexcept<Format, basic_keypair>());

    /**
     * Decodes a key pair from `input` in `format`, as `codecs::decode<basic_keypair>` does.
     *
     * Defined by `<webcpp/crypto/curves/secp256k1/formats.hpp>`, as `encode` is.
     *
     * @tparam Format The format's type.
     * @tparam Input The input's type: bytes, or a text for a PEM.
     * @param format The format.
     * @param input The encoding.
     * @return What `codecs::decode<basic_keypair>(format, input)` returns.
     */
    template <class Format, class Input>
    [[nodiscard]] static auto decode(Format const& format, Input const& input) noexcept(
        detail::decode_is_noexcept<basic_keypair, Format, Input>());

    /**
     * Decodes a key pair from `input` in `format`, its signing context from `memory_resource`, as
     * `from_secret` with a resource takes it: the decode without a resource, which takes the
     * context from `std::pmr::get_default_resource()`, into the program's own arena.
     *
     * The formats are a key pair's, `formats::raw`, `formats::pkcs8` and
     * `formats::pem(formats::pkcs8)`, with their errors; any other stops the build with crypto's
     * sentence, as the decode without a resource does. The input is bytes, a
     * `std::span<std::uint8_t const>` or what converts to one, or a text for the PEM, decoded in
     * place. The resource's allocation may throw, and the exception reaches the caller, every
     * secret buffer wiped. Defined by `<webcpp/crypto/curves/secp256k1/formats.hpp>`, as `encode`
     * is.
     *
     * @tparam Format The format's type.
     * @tparam Input The input's type: bytes, or a text for a PEM.
     * @param format The format.
     * @param input The encoding.
     * @param memory_resource The resource of the signing context, the one allocation; it must
     * outlive the key pair.
     * @return The key pair, or the error the decode without a resource gives for the same input.
     */
    template <class Format, class Input>
    [[nodiscard]] static auto decode(Format const& format, Input const& input,
                                     std::pmr::memory_resource* memory_resource);

    /**
     * Signs with one of secp256k1's four schemes: ECDSA over SHA-256 with RFC 6979's nonce, low
     * S, as libsecp256k1 signs; the same with the recovery id; Ethereum's recoverable ECDSA, the
     * same over Keccak-256 (EIP-2's low S); or BIP340's Schnorr, with 32 bytes of auxiliary
     * randomness drawn from the system's generator, as BIP340 recommends.
     *
     * @tparam Scheme `crypto::signing_schemes::ecdsa_sha256_t`,
     * `crypto::signing_schemes::ecdsa_sha256_recoverable_t`,
     * `crypto::signing_schemes::ecdsa_keccak256_recoverable_t` or
     * `crypto::signing_schemes::schnorr_t`; another scheme stops the build.
     * @tparam Input A message, bytes that convert to `std::span<std::uint8_t const>`, of any size,
     * empty included; or, for the three ECDSA schemes, `crypto::signing_schemes::prehashed<32>`;
     * anything else stops the build, and so does a message for `ecdsa_keccak256_recoverable` in a
     * program that does not link `/third_party//xkcp`.
     * @param signing_scheme `crypto::signing_schemes::ecdsa_sha256`,
     * `crypto::signing_schemes::ecdsa_sha256_recoverable`,
     * `crypto::signing_schemes::ecdsa_keccak256_recoverable` or `crypto::signing_schemes::schnorr`.
     * @param signing_input For ECDSA, the message, hashed inside the call with SHA-256, or with
     * Keccak-256 for `ecdsa_keccak256_recoverable`, or
     * `crypto::signing_schemes::prehashed{digest}`, a 32-byte digest signed as given (a Bitcoin
     * sighash, an EIP-191 or EIP-712 digest, a transaction's hash); for Schnorr, the message
     * itself, signed as given.
     * @return The scheme's signature: an `ecdsa_signature`, r then s, for `ecdsa_sha256`; a
     * `recoverable_signature`, r, s and the recovery id 0 to 3, for `ecdsa_sha256_recoverable` and
     * `ecdsa_keccak256_recoverable`; a `schnorr_signature`, BIP340's, for `schnorr`;
     * `invalid_state` moved from;
     * `entropy_unavailable` when Schnorr's auxiliary randomness cannot be drawn;
     * `backend_failure`.
     */
    template <class Scheme, class Input>
    [[nodiscard]] boost::system::result<
        webcpp::crypto::detail::signature_of_t<basic_keypair, Scheme>>
    sign([[maybe_unused]] Scheme signing_scheme, Input const& signing_input) const noexcept {
        secure::timing_guard const timing_scope;
        constexpr bool has_scheme =
            std::is_same_v<Scheme, signing_schemes::ecdsa_sha256_t> ||
            std::is_same_v<Scheme, signing_schemes::ecdsa_sha256_recoverable_t> ||
            std::is_same_v<Scheme, signing_schemes::ecdsa_keccak256_recoverable_t> ||
            std::is_same_v<Scheme, signing_schemes::schnorr_t>;
        static_assert(
            has_scheme,
            "webcpp::crypto: a secp256k1 key signs with crypto::signing_schemes::ecdsa_sha256, "
            "crypto::signing_schemes::ecdsa_sha256_recoverable, "
            "crypto::signing_schemes::ecdsa_keccak256_recoverable or "
            "crypto::signing_schemes::schnorr.");
        if constexpr (has_scheme) {
            detail::check_input<Scheme, Input, Backend>();
            if constexpr (!detail::input_valid_v<Scheme, Input, Backend>) {
                // Never compiled into a program: check_input stopped the build.
                return error::backend_failure;
            } else if constexpr (std::is_same_v<Scheme, signing_schemes::schnorr_t>) {
                return signed_schnorr_drawn(detail::message_bytes(signing_input));
            } else if constexpr (std::is_same_v<Scheme, signing_schemes::ecdsa_sha256_t>) {
                return signed_ecdsa(webcpp::crypto::detail::secp256k1_digest(signing_input), {});
            } else if constexpr (std::is_same_v<Scheme,
                                                signing_schemes::ecdsa_sha256_recoverable_t>) {
                return signed_recoverable(webcpp::crypto::detail::secp256k1_digest(signing_input));
            } else {
                return signed_recoverable(
                    webcpp::crypto::detail::secp256k1_keccak_digest(signing_input));
            }
        } else {
            // Never compiled into a program: the assertion above stopped the build.
            return error::backend_failure;
        }
    }

    /**
     * A hedged ECDSA signature over SHA-256: RFC 6979's nonce with 32 bytes of the caller's fresh
     * randomness mixed in (libsecp256k1's `ndata`), so that a fault or a side channel on one
     * signing does not repeat on the next; low S.
     *
     * @tparam Input A message, bytes that convert to `std::span<std::uint8_t const>`, or
     * `crypto::signing_schemes::prehashed<32>`; anything else stops the build.
     * @param signing_scheme `crypto::signing_schemes::ecdsa_sha256`.
     * @param signing_input The message, hashed with SHA-256 inside the call, or
     * `crypto::signing_schemes::prehashed{digest}`, a 32-byte digest signed as given.
     * @param extra_entropy 32 bytes from crypto's random device, new for each signature.
     * @return The signature, r then s; `invalid_state` moved from; `backend_failure`.
     */
    template <class Input>
    [[nodiscard]] boost::system::result<ecdsa_signature> sign(
        [[maybe_unused]] signing_schemes::ecdsa_sha256_t signing_scheme, Input const& signing_input,
        std::span<std::uint8_t const, 32> extra_entropy) const noexcept {
        secure::timing_guard const timing_scope;
        detail::check_input<signing_schemes::ecdsa_sha256_t, Input, Backend>();
        if constexpr (detail::input_valid_v<signing_schemes::ecdsa_sha256_t, Input, Backend>) {
            webcpp::crypto::detail::secp256k1_secret nonce_data;
            std::ranges::copy(extra_entropy, nonce_data.bytes.begin());
            return signed_ecdsa(webcpp::crypto::detail::secp256k1_digest(signing_input),
                                nonce_data.bytes);
        } else {
            // Never compiled into a program: check_input stopped the build.
            return error::backend_failure;
        }
    }

    /**
     * A BIP340 signature with the caller's 32 bytes of auxiliary randomness: for BIP340's test
     * vectors, and for a program that draws its own.
     *
     * @tparam Input A message, bytes that convert to `std::span<std::uint8_t const>`; a
     * `crypto::signing_schemes::prehashed` marker, or anything else, stops the build.
     * @param signing_scheme `crypto::signing_schemes::schnorr`.
     * @param message_input The message, of any length, signed as given.
     * @param auxiliary_random_bytes 32 bytes of fresh randomness, the caller's.
     * @return The signature; `invalid_state` moved from; `backend_failure`.
     */
    template <class Input>
    [[nodiscard]] boost::system::result<schnorr_signature> sign(
        [[maybe_unused]] signing_schemes::schnorr_t signing_scheme, Input const& message_input,
        std::span<std::uint8_t const, 32> auxiliary_random_bytes) const noexcept {
        secure::timing_guard const timing_scope;
        detail::check_input<signing_schemes::schnorr_t, Input, Backend>();
        if constexpr (detail::input_valid_v<signing_schemes::schnorr_t, Input, Backend>) {
            return signed_schnorr(detail::message_bytes(message_input), auxiliary_random_bytes);
        } else {
            // Never compiled into a program: check_input stopped the build.
            return error::backend_failure;
        }
    }

    /**
     * ECDH with a peer's public key: the shared point's x coordinate, unhashed, as P-256's `agree`
     * and WebCrypto's `deriveBits` give it, and what Wycheproof's ECDH vectors, Nostr's NIP-44
     * and other protocols that hash it themselves take.
     *
     * Tip: the x coordinate is not a key; a protocol derives its keys from it (NIP-44 with
     * HKDF), and that derivation is the protocol's.
     *
     * @param peer_key The peer's public key.
     * @return 32 secret bytes; `invalid_state` moved from; `backend_failure`, which a valid key
     * pair and a valid public key cannot cause.
     */
    [[nodiscard]] boost::system::result<secure::secret<32>> agree(
        public_key_type const& peer_key) const noexcept {
        secure::timing_guard const timing_scope;
        if (!keyed_) {
            return error::invalid_state;
        }
        secure::secret<32> shared_secret;
        if (auto const agreed = webcpp::crypto::detail::secp256k1_ecdh_engine::shared_x(
                state_, webcpp::crypto::detail::secp256k1_access::point(peer_key),
                shared_secret.writable());
            !agreed) {
            return agreed.error();
        }
        return shared_secret;
    }

    /**
     * ECDH with a peer's public key, hashed as libsecp256k1 hashes it by default: the SHA-256 of
     * the compressed shared point.
     *
     * @param peer_key The peer's public key.
     * @return 32 secret bytes; `invalid_state` moved from; `backend_failure`, which a valid key
     * pair and a valid public key cannot cause.
     */
    [[nodiscard]] boost::system::result<secure::secret<32>> agree_hashed(
        public_key_type const& peer_key) const noexcept {
        secure::timing_guard const timing_scope;
        if (!keyed_) {
            return error::invalid_state;
        }
        secure::secret<32> shared_secret;
        if (auto const agreed = webcpp::crypto::detail::secp256k1_ecdh_engine::shared_hashed(
                state_, webcpp::crypto::detail::secp256k1_access::point(peer_key),
                shared_secret.writable());
            !agreed) {
            return agreed.error();
        }
        return shared_secret;
    }

    /**
     * ECDH with a peer's public key: the shared point itself, SEC1 uncompressed (0x04, x, y).
     *
     * @param peer_key The peer's public key.
     * @return 65 secret bytes; `invalid_state` moved from; `backend_failure`, which a valid key
     * pair and a valid public key cannot cause.
     */
    [[nodiscard]] boost::system::result<secure::secret<65>> agree_point(
        public_key_type const& peer_key) const noexcept {
        secure::timing_guard const timing_scope;
        if (!keyed_) {
            return error::invalid_state;
        }
        secure::secret<65> shared_secret;
        if (auto const agreed = webcpp::crypto::detail::secp256k1_ecdh_engine::shared_point(
                state_, webcpp::crypto::detail::secp256k1_access::point(peer_key),
                shared_secret.writable());
            !agreed) {
            return agreed.error();
        }
        return shared_secret;
    }

    /**
     * Tweaks this key pair in place by a 32-byte tweak t: its x-only public key P becomes
     * P + t*G, and its secret key follows (`secp256k1_keypair_xonly_tweak_add`).
     *
     * The caller computes the tweak, as a protocol defines it.
     *
     * Allocates nothing; the pair keeps its context, its wiping and its behaviour when moved
     * from.
     *
     * @param tweak_bytes The 32-byte tweak, a big-endian scalar.
     * @return Nothing; `invalid_state` moved from; `invalid_secret_key` for a tweak not below
     * the group order, or one that gives no valid key (negligible, but checked), after which
     * the pair is wiped and empty, as moved from.
     */
    [[nodiscard]] boost::system::result<void> tweak_xonly(
        std::span<std::uint8_t const, 32> tweak_bytes) noexcept {
        secure::timing_guard const timing_scope;
        if (!keyed_) {
            return error::invalid_state;
        }
        using tweak_engine = webcpp::crypto::detail::secp256k1_engine_of<
            webcpp::crypto::detail::backend::secp256k1_capabilities::tweak>;
        if (!tweak_engine::key_xonly_add(state_, tweak_bytes)) {
            release();
            return error::invalid_secret_key;
        }
        return {};
    }

private:
    friend struct webcpp::crypto::detail::secp256k1_access;

    /** The engine of the key pair, on the family's one backend. */
    using key_engine = webcpp::crypto::detail::secp256k1_key_engine;

    basic_keypair() noexcept = default;

    /**
     * An ECDSA signature with RFC 6979's nonce, `extra_entropy` mixed in when it is not empty.
     *
     * @param message_hash The 32-byte hash signed.
     * @param extra_entropy Empty, or 32 bytes of extra entropy, libsecp256k1's `ndata`.
     * @return The signature, r then s, low-S; `invalid_state`; `backend_failure`.
     */
    [[nodiscard]] boost::system::result<ecdsa_signature> signed_ecdsa(
        std::span<std::uint8_t const, 32> message_hash,
        std::span<std::uint8_t const> extra_entropy) const noexcept {
        if (!keyed_) {
            return error::invalid_state;
        }
        std::array<std::uint8_t, 64> output_bytes{};
        if (auto const signed_result = webcpp::crypto::detail::secp256k1_ecdsa_engine::sign(
                state_, message_hash, extra_entropy, output_bytes);
            !signed_result) {
            return signed_result.error();
        }
        return webcpp::crypto::detail::signature_access::of<ecdsa_signature>(output_bytes);
    }

    /**
     * An ECDSA signature with its recovery id, RFC 6979's nonce, low S: the r and s of
     * `signed_ecdsa` with no extra entropy.
     *
     * @param message_hash The 32-byte hash signed.
     * @return The signature, r, s and the id 0 to 3; `invalid_state`; `backend_failure`.
     */
    [[nodiscard]] boost::system::result<recoverable_signature> signed_recoverable(
        std::span<std::uint8_t const, 32> message_hash) const noexcept {
        if (!keyed_) {
            return error::invalid_state;
        }
        std::array<std::uint8_t, recoverable_signature_size> output_bytes{};
        if (auto const signed_result = webcpp::crypto::detail::secp256k1_recoverable_engine::sign(
                state_, message_hash, output_bytes);
            !signed_result) {
            return signed_result.error();
        }
        return webcpp::crypto::detail::signature_access::of<recoverable_signature>(output_bytes);
    }

    /**
     * A BIP340 signature with the caller's auxiliary randomness, copied into a buffer wiped when
     * the call ends, the one copy crypto makes of it.
     *
     * @param message_bytes The message, of any length.
     * @param auxiliary_random_bytes 32 bytes of auxiliary randomness.
     * @return The signature; `invalid_state`; `backend_failure`.
     */
    [[nodiscard]] boost::system::result<schnorr_signature> signed_schnorr(
        std::span<std::uint8_t const> message_bytes,
        std::span<std::uint8_t const, 32> auxiliary_random_bytes) const noexcept {
        webcpp::crypto::detail::secp256k1_secret auxiliary_randomness;
        std::ranges::copy(auxiliary_random_bytes, auxiliary_randomness.bytes.begin());
        return signed_schnorr(message_bytes, auxiliary_randomness);
    }

    /**
     * A BIP340 signature with auxiliary randomness already in a buffer the caller owns and wipes,
     * read in place: no second copy is made.
     *
     * @param message_bytes The message, of any length.
     * @param auxiliary_randomness The 32 bytes of auxiliary randomness.
     * @return The signature; `invalid_state`; `backend_failure`.
     */
    [[nodiscard]] boost::system::result<schnorr_signature> signed_schnorr(
        std::span<std::uint8_t const> message_bytes,
        webcpp::crypto::detail::secp256k1_secret const& auxiliary_randomness) const noexcept {
        if (!keyed_) {
            return error::invalid_state;
        }
        std::array<std::uint8_t, 64> output_bytes{};
        if (auto const signed_result = webcpp::crypto::detail::secp256k1_schnorr_engine::sign(
                state_, message_bytes, auxiliary_randomness.bytes, output_bytes);
            !signed_result) {
            return signed_result.error();
        }
        return webcpp::crypto::detail::signature_access::of<schnorr_signature>(output_bytes);
    }

    /**
     * A BIP340 signature with 32 bytes of auxiliary randomness drawn from the system's generator
     * into a buffer wiped when the call ends, their one home: the signing reads them there.
     *
     * @param message_bytes The message, of any length.
     * @return The signature; `invalid_state` moved from, before any draw; `entropy_unavailable`
     * when the generator fails, or there is none (an Emscripten audio worklet); `backend_failure`.
     */
    [[nodiscard]] boost::system::result<schnorr_signature> signed_schnorr_drawn(
        std::span<std::uint8_t const> message_bytes) const noexcept {
        if (!keyed_) {
            return error::invalid_state;
        }
        webcpp::crypto::detail::secp256k1_secret auxiliary_randomness;
        auto const entropy_drawn =
            random_device().fill(auxiliary_randomness.bytes);  // lint-world: BIP340's aux_rand
        if (!entropy_drawn) {
            return error::entropy_unavailable;
        }
        return signed_schnorr(message_bytes, auxiliary_randomness);
    }

    /**
     * Wipes the key, destroys the context through the engine, and gives the context's storage
     * back to its resource.
     */
    void release() noexcept {
        key_engine::reset(state_);
        keyed_ = false;
        if (storage_ != nullptr) {
            memory_->deallocate(storage_, key_engine::context_size(), alignof(std::max_align_t));
            storage_ = nullptr;
        }
    }

    // The resource first, then the engine's state (its context's pointer, then libsecp256k1's key
    // pair), as the wipe test reads the key pair's offset.
    std::pmr::memory_resource* memory_ = nullptr;
    key_engine::state state_{};
    void* storage_ = nullptr;
    bool keyed_ = false;
};

/** A key pair on libsecp256k1. */
using keypair = basic_keypair<>;

}  // namespace webcpp::crypto::curves::secp256k1

namespace webcpp::crypto::detail {

template <class Backend>
inline bool secp256k1_access::keyed(
    curves::secp256k1::basic_keypair<Backend> const& key_pair) noexcept {
    return key_pair.keyed_;
}

template <class Backend>
inline secp256k1_key_engine::state const& secp256k1_access::key_state(
    curves::secp256k1::basic_keypair<Backend> const& key_pair) noexcept {
    return key_pair.state_;
}

inline secp256k1_point const& secp256k1_access::point(
    curves::secp256k1::public_key const& typed_key) noexcept {
    return typed_key.point_value_;
}

inline secp256k1_point& secp256k1_access::point(curves::secp256k1::public_key& typed_key) noexcept {
    return typed_key.point_value_;
}

inline curves::secp256k1::public_key secp256k1_access::make_public_key() noexcept {
    return {};
}

inline curves::secp256k1::xonly_public_key secp256k1_access::make_xonly_public_key(
    secp256k1_xonly_point const& native_key) noexcept {
    return curves::secp256k1::xonly_public_key(native_key);
}

/**
 * The public key that made a recoverable signature of a 32-byte digest
 * (`secp256k1_ecdsa_recover`), the work of `recover` under both recoverable schemes, unguarded:
 * each `recover` holds the guard and has checked the policy, `low_s_only`.
 *
 * A high S is refused before recovery (design R28), which libsecp256k1's recovery and Ethereum's
 * `ecrecover` would accept: `secp256k1_ecdsa_signature_normalize` on the compact signature, with no
 * output, says whether S is high.
 *
 * @param signature_bytes The signature: r, s, then the recovery id.
 * @param message_hash The 32-byte digest signed.
 * @return The key; `invalid_signature` for a recovery id above 3, an r or an s not below the
 * group order, a high S, or a signature from which no key is recovered.
 */
[[nodiscard]] inline boost::system::result<curves::secp256k1::public_key> secp256k1_recovered(
    std::array<std::uint8_t, curves::secp256k1::recoverable_signature_size> const& signature_bytes,
    std::span<std::uint8_t const, 32> message_hash) noexcept {
    // libsecp256k1 checks the id with ARG_CHECK, whose callback aborts: refused first here, and
    // again by the engine.
    if (signature_bytes[curves::secp256k1::recoverable_signature_size - 1] > 3) {
        return error::invalid_signature;
    }
    if (!secp256k1_ecdsa_engine::is_low_s(std::span(signature_bytes).first<64>())) {
        return error::invalid_signature;
    }
    curves::secp256k1::public_key recovered_key = secp256k1_access::make_public_key();
    if (!secp256k1_recoverable_engine::recover(signature_bytes, message_hash,
                                               secp256k1_access::point(recovered_key))) {
        return error::invalid_signature;
    }
    return recovered_key;
}

}  // namespace webcpp::crypto::detail

namespace webcpp::crypto::curves::secp256k1 {

/**
 * The public key that made a recoverable signature (`secp256k1_ecdsa_recover`) of ECDSA over
 * SHA-256: the same inputs as `sign(crypto::signing_schemes::ecdsa_sha256_recoverable, ...)`.
 *
 * It takes `crypto::verification_policies::low_s_only` alone (design R28): a high S is
 * `invalid_signature` before recovery; `low_s()` makes a high one low, flipping the recovery id,
 * and keeps the signer.
 *
 * Tip: recovery finds some key for almost any signature; the signature is the expected
 * signer's only when the key recovered is the one expected.
 *
 * @tparam Backend The backend, `backends::secp256k1`.
 * @tparam Policy `crypto::verification_policies::low_s_only_t`; anything else stops the build.
 * @tparam Signature `curves::secp256k1::recoverable_signature`; another type, bytes included,
 * stops the build.
 * @tparam Input A message, bytes that convert to `std::span<std::uint8_t const>`, or
 * `crypto::signing_schemes::prehashed<32>`; anything else stops the build.
 * @param signing_scheme `crypto::signing_schemes::ecdsa_sha256_recoverable`.
 * @param verification_policy `crypto::verification_policies::low_s_only`.
 * @param signature_value The signature: r, s, then the recovery id, 0 to 3; 65 bytes from a peer
 * are made into one by `recoverable_signature::from_bytes`.
 * @param signing_input The signed message, hashed with SHA-256 inside the call, or
 * `crypto::signing_schemes::prehashed{digest}`, the 32-byte digest signed.
 * @return The key; `invalid_signature` for a recovery id above 3, an r or an s not below the
 * group order, a high S, or a signature from which no key is recovered.
 */
template <class Backend = default_backend_t<families::secp256k1>, class Policy, class Signature,
          class Input>
[[nodiscard]] boost::system::result<public_key> recover(
    [[maybe_unused]] signing_schemes::ecdsa_sha256_recoverable_t signing_scheme,
    [[maybe_unused]] Policy verification_policy, Signature const& signature_value,
    Input const& signing_input) noexcept {
    secure::timing_guard const timing_scope;
    static_assert(webcpp::crypto::detail::secp256k1_refuses_others<families::secp256k1, Backend>);
    if constexpr (!detail::check_policy<Policy, signing_schemes::ecdsa_sha256_recoverable_t,
                                        void>()) {
        // Never compiled into a program: check_policy stopped the build.
        return error::invalid_signature;
    }
    auto const& signature_bytes = detail::checked_signature_bytes<
        recoverable_signature, signing_schemes::ecdsa_sha256_recoverable_t>(signature_value);
    detail::check_input<signing_schemes::ecdsa_sha256_recoverable_t, Input, Backend>();
    if constexpr (detail::input_valid_v<signing_schemes::ecdsa_sha256_recoverable_t, Input,
                                        Backend>) {
        return webcpp::crypto::detail::secp256k1_recovered(
            signature_bytes, webcpp::crypto::detail::secp256k1_digest(signing_input));
    } else {
        // Never compiled into a program: check_input stopped the build.
        return error::invalid_signature;
    }
}

/**
 * The public key that made a signature of Ethereum's recoverable ECDSA over Keccak-256
 * (`secp256k1_ecdsa_recover`), as Ethereum identifies a transaction's or a message's signer: the
 * same inputs as `sign(crypto::signing_schemes::ecdsa_keccak256_recoverable, signing_input)`.
 *
 * Ethereum's `v` is the program's to turn into the recovery id (27 + id for `personal_sign`,
 * 35 + 2 x chain id + id for EIP-155, the id itself, `yParity`, for a typed transaction), and the
 * address the program's to compute from the key: crypto computes neither.
 *
 * It takes `crypto::verification_policies::low_s_only` alone (design R28): a high S is
 * `invalid_signature` before recovery, as EIP-2 refuses one in a transaction, although
 * Ethereum's `ecrecover` precompile accepts it; a program recovering such a signature makes it
 * low first with `low_s()`, which flips the recovery id and keeps the signer.
 *
 * Tip: recovery finds some key for almost any signature; the signature is the expected
 * signer's only when the key, or its address, is the one expected.
 *
 * @tparam Backend The backend, `backends::secp256k1`.
 * @tparam Policy `crypto::verification_policies::low_s_only_t`; anything else stops the build.
 * @tparam Signature `curves::secp256k1::recoverable_signature`; another type, bytes included,
 * stops the build.
 * @tparam Input A message, bytes that convert to `std::span<std::uint8_t const>`, or
 * `crypto::signing_schemes::prehashed<32>`; anything else stops the build, and so does a message in
 * a program that does not link `/third_party//xkcp`.
 * @param signing_scheme `crypto::signing_schemes::ecdsa_keccak256_recoverable`.
 * @param verification_policy `crypto::verification_policies::low_s_only`.
 * @param signature_value The signature: r, s, then the recovery id, 0 to 3; 65 bytes from a peer
 * are made into one by `recoverable_signature::from_bytes`.
 * @param signing_input The signed message, hashed with Keccak-256 inside the call, or
 * `crypto::signing_schemes::prehashed{digest}`, the 32-byte digest signed (an EIP-191 or EIP-712
 * digest, a transaction's hash).
 * @return The key; `invalid_signature` for a recovery id above 3, an r or an s not below the
 * group order, a high S, or a signature from which no key is recovered.
 */
template <class Backend = default_backend_t<families::secp256k1>, class Policy, class Signature,
          class Input>
[[nodiscard]] boost::system::result<public_key> recover(
    [[maybe_unused]] signing_schemes::ecdsa_keccak256_recoverable_t signing_scheme,
    [[maybe_unused]] Policy verification_policy, Signature const& signature_value,
    Input const& signing_input) noexcept {
    secure::timing_guard const timing_scope;
    static_assert(webcpp::crypto::detail::secp256k1_refuses_others<families::secp256k1, Backend>);
    if constexpr (!detail::check_policy<Policy, signing_schemes::ecdsa_keccak256_recoverable_t,
                                        void>()) {
        // Never compiled into a program: check_policy stopped the build.
        return error::invalid_signature;
    }
    auto const& signature_bytes = detail::checked_signature_bytes<
        recoverable_signature, signing_schemes::ecdsa_keccak256_recoverable_t>(signature_value);
    detail::check_input<signing_schemes::ecdsa_keccak256_recoverable_t, Input, Backend>();
    if constexpr (detail::input_valid_v<signing_schemes::ecdsa_keccak256_recoverable_t, Input,
                                        Backend>) {
        return webcpp::crypto::detail::secp256k1_recovered(
            signature_bytes, webcpp::crypto::detail::secp256k1_keccak_digest(signing_input));
    } else {
        // Never compiled into a program: check_input stopped the build.
        return error::invalid_signature;
    }
}

/**
 * Stops the build: a `recover` of the arity before the verification policies,
 * `recover(scheme, signature, input)`, with no policy after the scheme; the message names the
 * policy `recover` takes, `crypto::verification_policies::low_s_only`, and for a scheme that is not
 * recoverable the two schemes `recover` takes.
 *
 * @tparam Backend The backend.
 * @tparam Scheme A scheme tag.
 * @tparam Signature The signature's type, which is no policy.
 * @tparam Input The input's type.
 * @param signing_scheme The scheme.
 * @param signature_value The signature.
 * @param signing_input The message or the marker.
 * @return Never: the call does not compile.
 */
template <class Backend = default_backend_t<families::secp256k1>, class Scheme, class Signature,
          class Input>
    requires(detail::is_scheme_v<Scheme> && !detail::is_policy_v<Signature>)
[[nodiscard]] boost::system::result<public_key> recover(
    [[maybe_unused]] Scheme signing_scheme, [[maybe_unused]] Signature const& signature_value,
    [[maybe_unused]] Input const& signing_input) noexcept {
    if constexpr (detail::is_recoverable_scheme_v<Scheme>) {
        detail::refuse_missing_policy<Scheme, void>();
    } else {
        static_assert(detail::refused_v<Scheme>,
                      "webcpp::crypto: curves::secp256k1::recover takes "
                      "crypto::signing_schemes::ecdsa_sha256_recoverable or "
                      "crypto::signing_schemes::ecdsa_keccak256_recoverable, then "
                      "crypto::verification_policies::low_s_only; another scheme's signature "
                      "verifies with crypto::verify.");
    }
    return error::invalid_signature;
}

}  // namespace webcpp::crypto::curves::secp256k1

namespace webcpp::crypto {

/**
 * Verifies an ECDSA signature over SHA-256 with a secp256k1 public key, with libsecp256k1's
 * static context, which allocates nothing, after its self-test.
 *
 * It takes `crypto::verification_policies::low_s_only` alone (design D9): a high S is refused, as
 * libsecp256k1 refuses it (Bitcoin's policy); `sign` gives low S, and
 * `ecdsa_signature::low_s()` makes a high one low.
 *
 * @tparam Backend The backend, `backends::secp256k1`, the only one; another stops the build.
 * @tparam Policy `crypto::verification_policies::low_s_only_t`; anything else stops the build.
 * @tparam Signature `curves::secp256k1::ecdsa_signature`; another type, a signature of another
 * curve or scheme or bytes, stops the build.
 * @tparam Input A message, bytes that convert to `std::span<std::uint8_t const>`, of any size,
 * empty included, or `crypto::signing_schemes::prehashed<32>`; anything else stops the build.
 * @param signing_scheme `crypto::signing_schemes::ecdsa_sha256`.
 * @param verification_policy `crypto::verification_policies::low_s_only`.
 * @param signature_value The signature, r then s; bytes from a peer are made into one by
 * `curves::secp256k1::ecdsa_signature::from_bytes`, and DER by
 * `codecs::decode<curves::secp256k1::ecdsa_signature>(crypto::formats::der, der_bytes)`.
 * @param signing_input The signed message, hashed with SHA-256 inside the call; or
 * `crypto::signing_schemes::prehashed{digest}`, the 32-byte digest signed (a Bitcoin sighash).
 * @param public_key The signer's public key: a key pair's `public_key()`, or
 * `curves::secp256k1::public_key::from_bytes` of its SEC1 bytes.
 * @return Nothing; `invalid_signature` for an r or an s not below the group order, a high S, or a
 * signature that does not verify.
 */
template <class Backend = default_backend_t<families::secp256k1>, class Policy, class Signature,
          class Input>
[[nodiscard]] boost::system::result<void> verify(
    [[maybe_unused]] signing_schemes::ecdsa_sha256_t signing_scheme,
    [[maybe_unused]] Policy verification_policy, Signature const& signature_value,
    Input const& signing_input, curves::secp256k1::public_key const& public_key) noexcept {
    secure::timing_guard const timing_scope;
    static_assert(detail::secp256k1_refuses_others<families::secp256k1, Backend>);
    if constexpr (!detail::check_policy<Policy, signing_schemes::ecdsa_sha256_t,
                                        curves::secp256k1::public_key>()) {
        // Never compiled into a program: check_policy stopped the build.
        return error::invalid_signature;
    } else {
        return detail::secp256k1_verify_ecdsa<Backend>(
            detail::checked_signature_bytes<curves::secp256k1::ecdsa_signature,
                                            signing_schemes::ecdsa_sha256_t>(signature_value),
            signing_input, detail::secp256k1_access::point(public_key));
    }
}

/**
 * Verifies a BIP340 signature under `crypto::verification_policies::canonical`, BIP340's
 * verification, against an x-only key, with libsecp256k1's static context, which allocates
 * nothing, after its self-test.
 *
 * @tparam Backend The backend, `backends::secp256k1`, the only one; another stops the build.
 * @tparam Signature `curves::secp256k1::schnorr_signature`; another type, bytes included, stops
 * the build.
 * @tparam Input A message, bytes that convert to `std::span<std::uint8_t const>`, of any size,
 * empty included; a `crypto::signing_schemes::prehashed` marker, or anything else, stops the build.
 * @param signing_scheme `crypto::signing_schemes::schnorr`.
 * @param verification_policy `crypto::verification_policies::canonical`.
 * @param signature_value The signature; 64 bytes from a peer are made into one by
 * `curves::secp256k1::schnorr_signature::from_bytes`.
 * @param message_input The signed message, as given.
 * @param xonly_key The signer's x-only key: a public key's `xonly()`, a key pair's
 * `xonly_public_key()`, MuSig2's aggregate key, or
 * `curves::secp256k1::xonly_public_key::from_bytes` of 32 bytes (a taproot output key, a Nostr
 * key).
 * @return Nothing; `invalid_signature` for a signature that does not verify.
 */
template <class Backend = default_backend_t<families::secp256k1>, class Signature, class Input>
[[nodiscard]] boost::system::result<void> verify(
    [[maybe_unused]] signing_schemes::schnorr_t signing_scheme,
    [[maybe_unused]] verification_policies::canonical_t verification_policy,
    Signature const& signature_value, Input const& message_input,
    curves::secp256k1::xonly_public_key const& xonly_key) noexcept {
    secure::timing_guard const timing_scope;
    static_assert(detail::secp256k1_refuses_others<families::secp256k1, Backend>);
    return detail::secp256k1_verify_schnorr_xonly<Backend>(
        detail::checked_signature_bytes<curves::secp256k1::schnorr_signature,
                                        signing_schemes::schnorr_t>(signature_value),
        message_input, detail::secp256k1_access::native(xonly_key));
}

/**
 * Stops the build: `crypto::verify` of `crypto::signing_schemes::schnorr` against an x-only key
 * under a policy BIP340 does not take (`any_s`, `low_s_only`); the message names the one it
 * takes, `crypto::verification_policies::canonical` (design D9, owner decision 17).
 *
 * @tparam Backend The backend.
 * @tparam Policy A verification policy other than `canonical_t`.
 * @tparam Signature The signature's type.
 * @tparam Input The input's type.
 * @param signing_scheme `crypto::signing_schemes::schnorr`.
 * @param verification_policy The policy.
 * @param signature_value The signature.
 * @param message_input The message.
 * @param xonly_key The x-only key.
 * @return Never: the call does not compile.
 */
template <class Backend = default_backend_t<families::secp256k1>, class Policy, class Signature,
          class Input>
    requires(detail::is_policy_v<Policy> &&
             !std::is_same_v<Policy, verification_policies::canonical_t>)
[[nodiscard]] boost::system::result<void> verify(
    [[maybe_unused]] signing_schemes::schnorr_t signing_scheme,
    [[maybe_unused]] Policy verification_policy, [[maybe_unused]] Signature const& signature_value,
    [[maybe_unused]] Input const& message_input,
    [[maybe_unused]] curves::secp256k1::xonly_public_key const& xonly_key) noexcept {
    static_cast<void>(detail::check_policy<Policy, signing_schemes::schnorr_t,
                                           curves::secp256k1::xonly_public_key>());
    return error::invalid_signature;
}

/**
 * Verifies a BIP340 signature under `crypto::verification_policies::canonical`, BIP340's
 * verification, against a secp256k1 public key, whose x-only form BIP340 reads (the parity of y is
 * dropped), with libsecp256k1's static context, which allocates nothing, after its self-test.
 *
 * @tparam Backend The backend, `backends::secp256k1`, the only one; another stops the build.
 * @tparam Policy `crypto::verification_policies::canonical_t`; anything else stops the build.
 * @tparam Signature `curves::secp256k1::schnorr_signature`; another type, bytes included, stops
 * the build.
 * @tparam Input A message, bytes that convert to `std::span<std::uint8_t const>`, of any size,
 * empty included; a `crypto::signing_schemes::prehashed` marker, or anything else, stops the build.
 * @param signing_scheme `crypto::signing_schemes::schnorr`.
 * @param verification_policy `crypto::verification_policies::canonical`.
 * @param signature_value The signature; 64 bytes from a peer are made into one by
 * `curves::secp256k1::schnorr_signature::from_bytes`.
 * @param message_input The signed message, as given.
 * @param public_key The signer's public key: a key pair's `public_key()`.
 * @return Nothing; `invalid_signature` for a signature that does not verify.
 */
template <class Backend = default_backend_t<families::secp256k1>, class Policy, class Signature,
          class Input>
[[nodiscard]] boost::system::result<void> verify(
    [[maybe_unused]] signing_schemes::schnorr_t signing_scheme,
    [[maybe_unused]] Policy verification_policy, Signature const& signature_value,
    Input const& message_input, curves::secp256k1::public_key const& public_key) noexcept {
    secure::timing_guard const timing_scope;
    static_assert(detail::secp256k1_refuses_others<families::secp256k1, Backend>);
    if constexpr (!detail::check_policy<Policy, signing_schemes::schnorr_t,
                                        curves::secp256k1::public_key>()) {
        // Never compiled into a program: check_policy stopped the build.
        return error::invalid_signature;
    } else {
        return detail::secp256k1_verify_schnorr_key<Backend>(
            detail::checked_signature_bytes<curves::secp256k1::schnorr_signature,
                                            signing_schemes::schnorr_t>(signature_value),
            message_input, detail::secp256k1_access::point(public_key));
    }
}

}  // namespace webcpp::crypto

namespace webcpp::crypto::detail {

/** A secp256k1 public key's formats are secp256k1's (`curves/secp256k1/formats.hpp`). */
template <>
inline constexpr curve_id curve_of_v<curves::secp256k1::public_key> = curve_id::secp256k1;

/** A BIP340 x-only public key's formats are secp256k1's. */
template <>
inline constexpr curve_id curve_of_v<curves::secp256k1::xonly_public_key> = curve_id::secp256k1;

/**
 * A secp256k1 key pair's formats are secp256k1's.
 *
 * @tparam Backend The key pair's backend.
 */
template <class Backend>
inline constexpr curve_id curve_of_v<curves::secp256k1::basic_keypair<Backend>> =
    curve_id::secp256k1;

/** A secp256k1 ECDSA signature's formats are secp256k1's. */
template <>
inline constexpr curve_id curve_of_v<curves::secp256k1::ecdsa_signature> = curve_id::secp256k1;

/** A secp256k1 recoverable signature's formats are secp256k1's. */
template <>
inline constexpr curve_id curve_of_v<curves::secp256k1::recoverable_signature> =
    curve_id::secp256k1;

/** A BIP340 signature's formats are secp256k1's. */
template <>
inline constexpr curve_id curve_of_v<curves::secp256k1::schnorr_signature> = curve_id::secp256k1;

/**
 * A secp256k1 key pair signs with ECDSA over SHA-256.
 *
 * @tparam Backend The key pair's backend.
 */
template <class Backend>
inline constexpr bool
    signs_with_v<curves::secp256k1::basic_keypair<Backend>, signing_schemes::ecdsa_sha256_t> = true;

/**
 * A secp256k1 key pair signs with ECDSA over SHA-256 with the recovery id.
 *
 * @tparam Backend The key pair's backend.
 */
template <class Backend>
inline constexpr bool signs_with_v<curves::secp256k1::basic_keypair<Backend>,
                                   signing_schemes::ecdsa_sha256_recoverable_t> = true;

/**
 * A secp256k1 key pair signs with Ethereum's recoverable ECDSA over Keccak-256.
 *
 * @tparam Backend The key pair's backend.
 */
template <class Backend>
inline constexpr bool signs_with_v<curves::secp256k1::basic_keypair<Backend>,
                                   signing_schemes::ecdsa_keccak256_recoverable_t> = true;

/**
 * A secp256k1 key pair signs with BIP340's Schnorr.
 *
 * @tparam Backend The key pair's backend.
 */
template <class Backend>
inline constexpr bool
    signs_with_v<curves::secp256k1::basic_keypair<Backend>, signing_schemes::schnorr_t> = true;

/** A secp256k1 public key verifies ECDSA over SHA-256. */
template <>
inline constexpr bool
    verifies_with_v<curves::secp256k1::public_key, signing_schemes::ecdsa_sha256_t> = true;

/** A secp256k1 public key verifies BIP340's Schnorr, through its x-only form. */
template <>
inline constexpr bool verifies_with_v<curves::secp256k1::public_key, signing_schemes::schnorr_t> =
    true;

/** A BIP340 x-only key verifies `schnorr`. */
template <>
inline constexpr bool
    verifies_with_v<curves::secp256k1::xonly_public_key, signing_schemes::schnorr_t> = true;

/**
 * A secp256k1 key pair's signature under ECDSA over SHA-256, `curves::secp256k1::ecdsa_signature`.
 *
 * @tparam Backend The key's backend.
 */
template <class Backend>
struct signature_of<curves::secp256k1::basic_keypair<Backend>, signing_schemes::ecdsa_sha256_t> {
    /** The signature type. */
    using type = curves::secp256k1::ecdsa_signature;
};

/**
 * A secp256k1 key pair's signature under ECDSA over SHA-256 with the recovery id,
 * `curves::secp256k1::recoverable_signature`.
 *
 * @tparam Backend The key's backend.
 */
template <class Backend>
struct signature_of<curves::secp256k1::basic_keypair<Backend>,
                    signing_schemes::ecdsa_sha256_recoverable_t> {
    /** The signature type. */
    using type = curves::secp256k1::recoverable_signature;
};

/**
 * A secp256k1 key pair's signature under Ethereum's recoverable ECDSA over Keccak-256,
 * `curves::secp256k1::recoverable_signature`, the type `ecdsa_sha256_recoverable` gives (design
 * R20): the bytes are the same, and the scheme is the input's hash.
 *
 * @tparam Backend The key's backend.
 */
template <class Backend>
struct signature_of<curves::secp256k1::basic_keypair<Backend>,
                    signing_schemes::ecdsa_keccak256_recoverable_t> {
    /** The signature type. */
    using type = curves::secp256k1::recoverable_signature;
};

/**
 * A secp256k1 key pair's signature under BIP340's Schnorr, `curves::secp256k1::schnorr_signature`.
 *
 * @tparam Backend The key's backend.
 */
template <class Backend>
struct signature_of<curves::secp256k1::basic_keypair<Backend>, signing_schemes::schnorr_t> {
    /** The signature type. */
    using type = curves::secp256k1::schnorr_signature;
};

/**
 * A secp256k1 public key's signature under ECDSA over SHA-256,
 * `curves::secp256k1::ecdsa_signature`.
 */
template <>
struct signature_of<curves::secp256k1::public_key, signing_schemes::ecdsa_sha256_t> {
    /** The signature type. */
    using type = curves::secp256k1::ecdsa_signature;
};

/**
 * A secp256k1 public key's signature under BIP340's Schnorr,
 * `curves::secp256k1::schnorr_signature`.
 */
template <>
struct signature_of<curves::secp256k1::public_key, signing_schemes::schnorr_t> {
    /** The signature type. */
    using type = curves::secp256k1::schnorr_signature;
};

/**
 * A BIP340 x-only key's signature under `schnorr`, `curves::secp256k1::schnorr_signature`.
 */
template <>
struct signature_of<curves::secp256k1::xonly_public_key, signing_schemes::schnorr_t> {
    /** The signature type. */
    using type = curves::secp256k1::schnorr_signature;
};

/**
 * A secp256k1 key pair's backend.
 *
 * @tparam Backend The key pair's backend.
 */
template <class Backend>
struct key_backend<curves::secp256k1::basic_keypair<Backend>> {
    /** The backend. */
    using type = Backend;
};

/** A secp256k1 public key's backend, libsecp256k1, the curve's one. */
template <>
struct key_backend<curves::secp256k1::public_key> {
    /** The backend. */
    using type = backends::secp256k1;
};

/** A BIP340 x-only key's backend, libsecp256k1, the curve's one. */
template <>
struct key_backend<curves::secp256k1::xonly_public_key> {
    /** The backend. */
    using type = backends::secp256k1;
};

/**
 * ECDSA over SHA-256 on a secp256k1 public key accepts `low_s_only` alone (design D9):
 * libsecp256k1's rule, Bitcoin's.
 */
template <>
struct accepted_policies<signing_schemes::ecdsa_sha256_t, curves::secp256k1::public_key> {
    /** The policies. */
    using type = policy_list<verification_policies::low_s_only_t>;
};

/**
 * BIP340's Schnorr on a secp256k1 public key accepts `canonical` alone (design D9): BIP340's
 * verification, which accepts only r below p and s below n.
 */
template <>
struct accepted_policies<signing_schemes::schnorr_t, curves::secp256k1::public_key> {
    /** The policies. */
    using type = policy_list<verification_policies::canonical_t>;
};

/** BIP340's Schnorr on an x-only key accepts `canonical` alone, as on the public key. */
template <>
struct accepted_policies<signing_schemes::schnorr_t, curves::secp256k1::xonly_public_key> {
    /** The policies. */
    using type = policy_list<verification_policies::canonical_t>;
};

/**
 * `recover` under ECDSA over SHA-256 with the recovery id accepts `low_s_only` alone (design
 * R28): a high S is refused before recovery. It has no key: `void` stands for the one it gives.
 */
template <>
struct accepted_policies<signing_schemes::ecdsa_sha256_recoverable_t, void> {
    /** The policies. */
    using type = policy_list<verification_policies::low_s_only_t>;
};

/**
 * `recover` under Ethereum's recoverable ECDSA over Keccak-256 accepts `low_s_only` alone (design
 * R28), as EIP-2 for a transaction.
 */
template <>
struct accepted_policies<signing_schemes::ecdsa_keccak256_recoverable_t, void> {
    /** The policies. */
    using type = policy_list<verification_policies::low_s_only_t>;
};

/**
 * `crypto::verify` of ECDSA over SHA-256 against a secp256k1 public key is secp256k1's, so that
 * the catch-all steps aside.
 */
template <>
inline constexpr bool
    has_verifier_v<signing_schemes::ecdsa_sha256_t, curves::secp256k1::public_key> = true;

/**
 * `crypto::verify` of `schnorr` against a secp256k1 public key is secp256k1's, so that the
 * catch-all steps aside.
 */
template <>
inline constexpr bool has_verifier_v<signing_schemes::schnorr_t, curves::secp256k1::public_key> =
    true;

/**
 * `crypto::verify` of `schnorr` against an x-only key is secp256k1's, so that the catch-all steps
 * aside.
 */
template <>
inline constexpr bool
    has_verifier_v<signing_schemes::schnorr_t, curves::secp256k1::xonly_public_key> = true;

}  // namespace webcpp::crypto::detail

// The key pair concepts (design D4), on the family's one backend, which this header includes: it
// signs and agrees.
static_assert(
    ::webcpp::crypto::keypair<
        ::webcpp::crypto::curves::secp256k1::basic_keypair<::webcpp::crypto::backends::secp256k1>>,
    "webcpp::crypto: secp256k1's key pair meets crypto::keypair.");
static_assert(
    ::webcpp::crypto::signing_keypair<
        ::webcpp::crypto::curves::secp256k1::basic_keypair<::webcpp::crypto::backends::secp256k1>>,
    "webcpp::crypto: secp256k1's key pair meets crypto::signing_keypair.");
static_assert(
    ::webcpp::crypto::agreement_keypair<
        ::webcpp::crypto::curves::secp256k1::basic_keypair<::webcpp::crypto::backends::secp256k1>>,
    "webcpp::crypto: secp256k1's key pair meets crypto::agreement_keypair.");

#endif  // WEBCPP_CRYPTO_CURVES_SECP256K1_HPP
