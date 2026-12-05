// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

/**
 The backend libsecp256k1: its v0.8.0, built from its sources by `/third_party//secp256k1`,
 every module on. It serves `curves::secp256k1::keypair` and its `sign`, `crypto::verify` of
 `crypto::signing_schemes::ecdsa_sha256` and `crypto::signing_schemes::schnorr`, `recover`, the
 parsed `public_key`, the DER and low-S functions, the x-only tweak, the tweaks and combination of
 `curves/secp256k1/tweak.hpp`, the SPKI and PKCS#8 of `curves/secp256k1/formats.hpp`, the
 ElligatorSwift of `curves/secp256k1/ellswift.hpp`, the MuSig2 of `curves/secp256k1/musig.hpp` and
 the silent payments of `curves/secp256k1/silent_payments.hpp`, and its whole C API stays reachable
 through
 `<secp256k1*.h>`.

 @see "secp256k1", in the guide.
*/
#ifndef WEBCPP_CRYPTO_BACKENDS_SECP256K1_HPP
#define WEBCPP_CRYPTO_BACKENDS_SECP256K1_HPP

#include <webcpp/crypto/config.hpp>

#ifndef WEBCPP_CRYPTO_HAS_SECP256K1
#error \
    "webcpp::crypto: <webcpp/crypto/curves/secp256k1.hpp> needs libsecp256k1, which is not linked. In the program's Jamfile, add /third_party//secp256k1 beside /webcpp/crypto//crypto. (without b2: define WEBCPP_CRYPTO_HAS_SECP256K1=1 and link libsecp256k1 built with webcpp's src/canary_secp256k1.c)"
#else

#include <webcpp/crypto/detail/canary.h>
#include <webcpp/crypto/detail/backend/secp256k1.hpp>
#include <webcpp/crypto/detail/engines.hpp>
#include <webcpp/crypto/error.hpp>
#include <webcpp/secure/declassify.hpp>
#include <webcpp/secure/erase_secret.hpp>

#include <secp256k1.h>
#include <secp256k1_ecdh.h>
#include <secp256k1_ellswift.h>
#include <secp256k1_extrakeys.h>
#include <secp256k1_musig.h>
#include <secp256k1_preallocated.h>
#include <secp256k1_recovery.h>
#include <secp256k1_schnorrsig.h>
#include <secp256k1_silentpayments.h>

#include <boost/system/result.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <span>
#include <string_view>
#include <type_traits>

#ifdef WEBCPP_CRYPTO_SECP256K1_CANARY_CONFIGURATION
/** The configuration the canary names: a test's, here. */
#define WEBCPP_CRYPTO_DETAIL_SECP256K1_CONFIGURATION WEBCPP_CRYPTO_SECP256K1_CANARY_CONFIGURATION
#elif defined(WEBCPP_CRYPTO_SECP256K1_SMALL_TABLES)
/** The configuration the canary names: the small tables third_party/Jamfile built. */
#define WEBCPP_CRYPTO_DETAIL_SECP256K1_CONFIGURATION w2c2x5
#else
/** The configuration the canary names: the large tables third_party/Jamfile built. */
#define WEBCPP_CRYPTO_DETAIL_SECP256K1_CONFIGURATION w15c11x6
#endif
/** The canary's name, which every libsecp256k1 function of crypto reads. */
#define WEBCPP_CRYPTO_DETAIL_SECP256K1_CANARY                              \
    WEBCPP_CRYPTO_DETAIL_CANARY(secp256k1, WEBCPP_CRYPTO_SECP256K1_COMMIT, \
                                WEBCPP_CRYPTO_DETAIL_SECP256K1_CONFIGURATION)

#ifdef _MSC_VER
#pragma detect_mismatch(                                                           \
    "webcpp_crypto_backend_secp256k1",                                             \
    WEBCPP_CRYPTO_DETAIL_MISMATCH_VALUE(secp256k1, WEBCPP_CRYPTO_SECP256K1_COMMIT, \
                                        WEBCPP_CRYPTO_DETAIL_SECP256K1_CONFIGURATION))
#endif

// src/canary_secp256k1.c defines the canary with a constant, so its initialisation is static, never
// dynamic; constinit, on this declaration, states it.
extern "C" constinit const char WEBCPP_CRYPTO_DETAIL_SECP256K1_CANARY;

namespace webcpp::crypto::backends {

/** The backend libsecp256k1. @see "The backends", in the guide. */
struct secp256k1 {
    /** The backend's name, which the examples print. */
    static constexpr std::string_view name = "secp256k1";
};

}  // namespace webcpp::crypto::backends

namespace webcpp::crypto::detail {

// NOLINTBEGIN(bugprone-signed-bitwise): libsecp256k1's macros shift a signed constant
#if defined(WEBCPP_SECURE_CT_VALGRIND) || defined(WEBCPP_SECURE_CT_MSAN)
/**
 * The flags of a context that signs and verifies, under a constant-time checker:
 * `SECP256K1_CONTEXT_DECLASSIFY`, so that libsecp256k1 marks its own public values public (a
 * nonce's retry, a verdict), as its `ctime_tests.c` does; the checker then reports any other
 * branch on a secret.
 */
inline constexpr unsigned secp256k1_context_flags = SECP256K1_CONTEXT_DECLASSIFY;
#else
/** The flags of a context that signs and verifies: none. */
inline constexpr unsigned secp256k1_context_flags = SECP256K1_CONTEXT_NONE;
#endif

/** The flag of the SEC1 compressed form. */
inline constexpr unsigned secp256k1_compressed = SECP256K1_EC_COMPRESSED;

/** The flag of the SEC1 uncompressed form. */
inline constexpr unsigned secp256k1_uncompressed = SECP256K1_EC_UNCOMPRESSED;

// NOLINTEND(bugprone-signed-bitwise)

/**
 * Whether libsecp256k1 accepted: what it returned on a secret, marked public for the
 * constant-time checks (`secure::declassify`) where webcpp branches on it, as its
 * `ctime_tests.c` marks each verdict.
 *
 * @param returned_code What the function returned: 1, or 0 when it refused.
 * @return Whether it accepted.
 */
[[nodiscard]] inline bool secp256k1_accepted(int returned_code) noexcept {
    // Not const: the comparison reads it again after the mark (secure::declassify's tip).
    // NOLINTNEXTLINE(misc-const-correctness): see above
    int accepted_verdict = returned_code;
    secure::declassify(accepted_verdict);
    return accepted_verdict != 0;
}

/**
 * Secret bytes out of a key pair, its secret key or its context's seed, wiped when the scope
 * ends on every path, a failure's or an exception's included.
 */
struct secp256k1_secret {
    /** The secret bytes. */
    std::array<unsigned char, 32> bytes{};

    /** Wipes the bytes. */
    ~secp256k1_secret() { secure::erase_secret(bytes); }
};

/**
 * Reads libsecp256k1's canary and runs its self-test: what every engine function that works on
 * the static context does first, as the curve's functions did before the engines.
 */
inline void secp256k1_static_entry() noexcept {
    read_canary(WEBCPP_CRYPTO_DETAIL_SECP256K1_CANARY);
    secp256k1_selftest();
}

/**
 * Whether 32 bytes of a compact signature, its r or its s, are not zero.
 *
 * @param half_bytes The 32 bytes.
 * @return Whether one byte is not zero.
 */
[[nodiscard]] inline bool secp256k1_nonzero(std::span<std::uint8_t const, 32> half_bytes) noexcept {
    return std::ranges::any_of(half_bytes,
                               [](std::uint8_t octet_value) { return octet_value != 0; });
}

/**
 * Parses a compact ECDSA signature, r then s, each below the group order and not zero.
 *
 * @param compact_signature The 64 bytes.
 * @param parsed_value Where the parsed signature goes.
 * @return Whether it is a signature: false in every way it can be wrong.
 */
[[nodiscard]] inline bool secp256k1_parse_compact(
    std::span<std::uint8_t const, 64> compact_signature,
    secp256k1_ecdsa_signature& parsed_value) noexcept {
    return secp256k1_ecdsa_signature_parse_compact(secp256k1_context_static, &parsed_value,
                                                   compact_signature.data()) != 0 &&
           secp256k1_nonzero(compact_signature.first<32>()) &&
           secp256k1_nonzero(compact_signature.last<32>());
}

/**
 * A key pair's public key, marked public (`secure::declassify`): libsecp256k1 derives it from the
 * secret and marks it public only where it loads the key pair itself, and its `ctime_tests.c`
 * marks a key pair's public key by hand where it reads one.
 *
 * @param secp_context The key pair's context.
 * @param key_pair libsecp256k1's key pair.
 * @return The public key.
 */
[[nodiscard]] inline secp256k1_pubkey secp256k1_public_point(
    secp256k1_context const* secp_context, secp256k1_keypair const& key_pair) noexcept {
    secp256k1_pubkey public_point{};
    // libsecp256k1 returns 1 always: a key pair holds its public key.
    static_cast<void>(secp256k1_keypair_pub(secp_context, &public_point, &key_pair));
    secure::declassify(public_point);
    return public_point;
}

extern "C" {

/**
 * libsecp256k1's ECDH hash function that hashes nothing: the shared point's x coordinate,
 * 32 bytes, as Wycheproof's and NIP-44's ECDH give it. C linkage, as libsecp256k1's function
 * pointer type has.
 *
 * @return 1, always.
 */
inline int webcpp_crypto_detail_secp256k1_copy_x(unsigned char* output_bytes,
                                                 unsigned char const* x_coordinate,
                                                 unsigned char const* /*y_coordinate*/,
                                                 void* /*user_data*/) noexcept {
    std::memcpy(output_bytes, x_coordinate, 32);
    return 1;
}

/**
 * libsecp256k1's ECDH hash function that writes the shared point, SEC1 uncompressed:
 * 0x04, x, y, 65 bytes.
 *
 * @return 1, always.
 */
inline int webcpp_crypto_detail_secp256k1_copy_point(unsigned char* output_bytes,
                                                     unsigned char const* x_coordinate,
                                                     unsigned char const* y_coordinate,
                                                     void* /*user_data*/) noexcept {
    output_bytes[0] = 0x04;
    std::memcpy(output_bytes + 1, x_coordinate, 32);
    std::memcpy(output_bytes + 33, y_coordinate, 32);
    return 1;
}

}  // extern "C"

/**
 * What `scan` gives libsecp256k1 as its label context: the caller's lookup, and the function that
 * calls it, so that the C callback reaches a C++ callable of any type.
 */
struct secp256k1_label_context {
    /** The caller's lookup, which outlives the scan. */
    void const* lookup_object;
    /** Calls the lookup with a candidate label's 33 bytes: its tweak's 32 bytes, or null. */
    unsigned char const* (*call_lookup)(void const*, unsigned char const*) noexcept;
};

extern "C" {

/**
 * libsecp256k1's label lookup callback, which reaches the caller's lookup through the
 * `secp256k1_label_context` it is given. C linkage, as libsecp256k1's function pointer type has.
 *
 * @param label_bytes The candidate label's 33 bytes.
 * @param label_context The `secp256k1_label_context`.
 * @return The label's tweak, or null.
 */
inline unsigned char const* webcpp_crypto_detail_secp256k1_label_lookup(
    unsigned char const* label_bytes, void const* label_context) noexcept {
    auto const* const typed_context = static_cast<secp256k1_label_context const*>(label_context);
    return typed_context->call_lookup(typed_context->lookup_object, label_bytes);
}

}  // extern "C"

/**
 * A secp256k1 key pair's state on libsecp256k1: its signing context, in storage the key pair's
 * resource gave, and libsecp256k1's key pair, the secret and public key. Every engine that uses the
 * key reads this state, which it names `key_state`.
 */
struct secp256k1_key_state {
    /** The randomised signing context; null before `start` and after `reset`. */
    secp256k1_context* context = nullptr;
    /** The secret and public key. */
    secp256k1_keypair keypair{};
};

/**
 * The key pair on libsecp256k1 (design D8): the context's size, start and randomisation in the
 * storage the public layer allocated (an engine never allocates, design D2), the secret's check
 * and import, the public key in its forms, the secret back, and `move` and `reset`, which destroy
 * the context and wipe the key and leave the storage to the public layer to give back.
 */
template <>
struct secp256k1_engine<backend::secp256k1_capabilities::key, backends::secp256k1> {
    /** The state. */
    using state = secp256k1_key_state;
    /** A public point, libsecp256k1's. */
    using point = secp256k1_pubkey;
    /** A BIP340 x-only key, libsecp256k1's. */
    using xonly_point = secp256k1_xonly_pubkey;

    /**
     * The bytes a signing context takes, which the public layer allocates.
     *
     * @return libsecp256k1's preallocated size for the context's flags.
     */
    [[nodiscard]] static std::size_t context_size() noexcept {
        read_canary(WEBCPP_CRYPTO_DETAIL_SECP256K1_CANARY);
        return secp256k1_context_preallocated_size(secp256k1_context_flags);
    }

    /**
     * Whether 32 bytes are a secret key: not zero and below the group order.
     *
     * @param secret_bytes The 32 bytes.
     * @return Whether libsecp256k1 accepts them, marked public.
     */
    [[nodiscard]] static bool valid_secret(
        std::span<std::uint8_t const, backend::secret_key_size> secret_bytes) noexcept {
        secp256k1_static_entry();
        return secp256k1_accepted(
            secp256k1_ec_seckey_verify(secp256k1_context_static, secret_bytes.data()));
    }

    /**
     * Makes the signing context in `storage` and randomises it with `seed_bytes`.
     *
     * @param empty_state A state whose context is null.
     * @param context_storage `context_size()` bytes, aligned to `alignof(std::max_align_t)`.
     * @param seed_bytes 32 bytes from the random device.
     * @return Nothing; `backend_failure` should libsecp256k1 refuse the randomisation, which
     * v0.8.0 does only on the static context; the context is made either way, and `reset`
     * destroys it.
     */
    [[nodiscard]] static boost::system::result<void> start(
        state& empty_state, void* context_storage,
        std::span<std::uint8_t const, backend::secret_key_size> seed_bytes) noexcept {
        read_canary(WEBCPP_CRYPTO_DETAIL_SECP256K1_CANARY);
        empty_state.context =
            secp256k1_context_preallocated_create(context_storage, secp256k1_context_flags);
        if (!secp256k1_accepted(
                secp256k1_context_randomize(empty_state.context, seed_bytes.data()))) {
            return error::backend_failure;
        }
        return {};
    }

    /**
     * Makes the key pair from its secret, with the state's context.
     *
     * @param started_state A state `start` made.
     * @param secret_bytes 32 bytes `valid_secret` accepted.
     * @return Nothing; `backend_failure` should libsecp256k1 refuse them, which it does only for a
     * secret `valid_secret` refuses.
     */
    [[nodiscard]] static boost::system::result<void> import_secret(
        state& started_state,
        std::span<std::uint8_t const, backend::secret_key_size> secret_bytes) noexcept {
        read_canary(WEBCPP_CRYPTO_DETAIL_SECP256K1_CANARY);
        if (!secp256k1_accepted(secp256k1_keypair_create(
                started_state.context, &started_state.keypair, secret_bytes.data()))) {
            return error::backend_failure;
        }
        return {};
    }

    /**
     * The public key, SEC1 compressed.
     *
     * @param keyed_state A keyed state.
     * @param public_output 33 bytes.
     * @return Nothing; never an error.
     */
    [[nodiscard]] static boost::system::result<void> public_key(
        state const& keyed_state,
        std::span<std::uint8_t, backend::secp256k1_compressed_size> public_output) noexcept {
        read_canary(WEBCPP_CRYPTO_DETAIL_SECP256K1_CANARY);
        secp256k1_pubkey const public_point =
            secp256k1_public_point(keyed_state.context, keyed_state.keypair);
        std::size_t written_size = public_output.size();
        static_cast<void>(secp256k1_ec_pubkey_serialize(secp256k1_context_static,
                                                        public_output.data(), &written_size,
                                                        &public_point, secp256k1_compressed));
        return {};
    }

    /**
     * The public key's point, marked public.
     *
     * @param keyed_state A keyed state.
     * @param point_output The point.
     */
    static void public_point(state const& keyed_state, point& point_output) noexcept {
        read_canary(WEBCPP_CRYPTO_DETAIL_SECP256K1_CANARY);
        point_output = secp256k1_public_point(keyed_state.context, keyed_state.keypair);
    }

    /**
     * The key pair's x-only key and the parity of its y (`secp256k1_keypair_xonly_pub`), marked
     * public, as the point is.
     *
     * @param keyed_state A keyed state.
     * @param xonly_output The x-only key.
     * @param parity_output 0 when y is even, 1 when it is odd.
     */
    static void xonly_key(state const& keyed_state, xonly_point& xonly_output,
                          int& parity_output) noexcept {
        read_canary(WEBCPP_CRYPTO_DETAIL_SECP256K1_CANARY);
        // libsecp256k1 returns 1 always: a key pair holds its public key.
        static_cast<void>(secp256k1_keypair_xonly_pub(keyed_state.context, &xonly_output,
                                                      &parity_output, &keyed_state.keypair));
        secure::declassify(xonly_output);
        secure::declassify(parity_output);
    }

    /**
     * The secret key (`secp256k1_keypair_sec`).
     *
     * @param keyed_state A keyed state.
     * @param secret_output 32 bytes.
     * @return Nothing; never an error.
     */
    [[nodiscard]] static boost::system::result<void> export_secret(
        state const& keyed_state,
        std::span<std::uint8_t, backend::secret_key_size> secret_output) noexcept {
        read_canary(WEBCPP_CRYPTO_DETAIL_SECP256K1_CANARY);
        // libsecp256k1 returns 1 always: a key pair holds its secret key.
        static_cast<void>(
            secp256k1_keypair_sec(keyed_state.context, secret_output.data(), &keyed_state.keypair));
        return {};
    }

    /**
     * Moves a state: the target takes the context and the key, the source is left as `reset`
     * leaves it.
     *
     * @param target_state A state `reset` left, or never started.
     * @param source_state The source.
     */
    static void move(state& target_state, state& source_state) noexcept {
        target_state.context = source_state.context;
        target_state.keypair = source_state.keypair;
        source_state.context = nullptr;
        secure::erase_secret(std::span(&source_state.keypair, 1));
    }

    /**
     * Wipes the key and destroys the context, whose storage the public layer gives back.
     *
     * @param any_state The state.
     */
    static void reset(state& any_state) noexcept {
        secure::erase_secret(std::span(&any_state.keypair, 1));
        if (any_state.context != nullptr) {
            secp256k1_context_preallocated_destroy(any_state.context);
            any_state.context = nullptr;
        }
    }
};

/**
 * The points and x-only keys on libsecp256k1's static context, which allocates nothing: public
 * data only.
 */
template <>
struct secp256k1_engine<backend::secp256k1_capabilities::point, backends::secp256k1> {
    /** A public point, libsecp256k1's. */
    using point = secp256k1_pubkey;
    /** A BIP340 x-only key, libsecp256k1's. */
    using xonly_point = secp256k1_xonly_pubkey;

    /**
     * Parses a public key of 33 bytes, compressed, or 65, uncompressed. libsecp256k1 also accepts
     * X9.62's hybrid forms, prefix 06 or 07, of 65 bytes; they are refused here, as every prefix
     * other than 02, 03 and 04 is.
     *
     * @param encoded_bytes The key, SEC1.
     * @param point_output Where the parsed key goes.
     * @return Whether it is a key: false in every way it can be wrong.
     */
    [[nodiscard]] static bool parse(std::span<std::uint8_t const> encoded_bytes,
                                    point& point_output) noexcept {
        secp256k1_static_entry();
        bool const is_sized = encoded_bytes.size() == backend::secp256k1_compressed_size ||
                              (encoded_bytes.size() == backend::secp256k1_uncompressed_size &&
                               encoded_bytes[0] == 0x04);
        return is_sized &&
               secp256k1_ec_pubkey_parse(secp256k1_context_static, &point_output,
                                         encoded_bytes.data(), encoded_bytes.size()) != 0;
    }

    /**
     * The point, SEC1 compressed.
     *
     * @param point_value A valid point.
     * @param compressed_output 33 bytes.
     */
    static void serialize(
        point const& point_value,
        std::span<std::uint8_t, backend::secp256k1_compressed_size> compressed_output) noexcept {
        serialized(point_value, compressed_output, secp256k1_compressed);
    }

    /**
     * The point, SEC1 uncompressed.
     *
     * @param point_value A valid point.
     * @param uncompressed_output 65 bytes.
     */
    static void serialize(point const& point_value,
                          std::span<std::uint8_t, backend::secp256k1_uncompressed_size>
                              uncompressed_output) noexcept {
        serialized(point_value, uncompressed_output, secp256k1_uncompressed);
    }

    /**
     * libsecp256k1's comparison of two points, which reads both as compressed encodings. Both are
     * valid: no public key is made otherwise, so the illegal callback is never reached.
     *
     * @return Negative, zero or positive, as `memcmp`.
     */
    [[nodiscard]] static int compare(point const& left_point, point const& right_point) noexcept {
        read_canary(WEBCPP_CRYPTO_DETAIL_SECP256K1_CANARY);
        return secp256k1_ec_pubkey_cmp(secp256k1_context_static, &left_point, &right_point);
    }

    /**
     * A point's BIP340 x-only form; the parity of y is dropped.
     *
     * @param point_value A valid point.
     * @param xonly_output The x-only key.
     */
    static void to_xonly(point const& point_value, xonly_point& xonly_output) noexcept {
        secp256k1_static_entry();
        // libsecp256k1 returns 1 always: every valid point has an x-only form.
        static_cast<void>(secp256k1_xonly_pubkey_from_pubkey(secp256k1_context_static,
                                                             &xonly_output, nullptr, &point_value));
    }

    /**
     * BIP340's lift_x of 32 bytes.
     *
     * @param xonly_bytes 32 bytes, big-endian x.
     * @param xonly_output The key.
     * @return Whether they are a point's x: below p, and x^3 + 7 a square.
     */
    [[nodiscard]] static bool parse_xonly(
        std::span<std::uint8_t const, backend::secp256k1_element_size> xonly_bytes,
        xonly_point& xonly_output) noexcept {
        secp256k1_static_entry();
        return secp256k1_xonly_pubkey_parse(secp256k1_context_static, &xonly_output,
                                            xonly_bytes.data()) != 0;
    }

    /**
     * An x-only key's 32 bytes.
     *
     * @param xonly_value A valid key.
     * @param xonly_output 32 bytes.
     */
    static void serialize_xonly(
        xonly_point const& xonly_value,
        std::span<std::uint8_t, backend::secp256k1_element_size> xonly_output) noexcept {
        secp256k1_static_entry();
        // libsecp256k1 returns 1 always: every key here is valid.
        static_cast<void>(secp256k1_xonly_pubkey_serialize(secp256k1_context_static,
                                                           xonly_output.data(), &xonly_value));
    }

    /**
     * libsecp256k1's comparison of two x-only keys, which reads them as their 32 bytes. Both are
     * valid: no key is made otherwise, so the illegal callback is never reached.
     *
     * @return Negative, zero or positive, as `memcmp`.
     */
    [[nodiscard]] static int compare_xonly(xonly_point const& left_key,
                                           xonly_point const& right_key) noexcept {
        read_canary(WEBCPP_CRYPTO_DETAIL_SECP256K1_CANARY);
        return secp256k1_xonly_pubkey_cmp(secp256k1_context_static, &left_key, &right_key);
    }

private:
    /**
     * The point in the SEC1 form `encoding_flags` names.
     *
     * @param point_value A valid point.
     * @param output_bytes 33 or 65 bytes.
     * @param encoding_flags libsecp256k1's flag of the form.
     */
    static void serialized(point const& point_value, std::span<std::uint8_t> output_bytes,
                           unsigned encoding_flags) noexcept {
        secp256k1_static_entry();
        std::size_t written_size = output_bytes.size();
        static_cast<void>(secp256k1_ec_pubkey_serialize(secp256k1_context_static,
                                                        output_bytes.data(), &written_size,
                                                        &point_value, encoding_flags));
    }
};

/**
 * ECDSA over a 32-byte digest, RFC 6979's nonce, low S, with the key pair's context; its
 * verification and its signature's forms on the static context.
 */
template <>
struct secp256k1_engine<backend::secp256k1_capabilities::ecdsa, backends::secp256k1> {
    /** The key pair's state, which signing reads. */
    using key_state = secp256k1_key_state;
    /** A public point, libsecp256k1's. */
    using point = secp256k1_pubkey;

    /**
     * Signs a digest, `extra_entropy` mixed into the nonce when it is not empty (libsecp256k1's
     * `ndata`).
     *
     * @param signing_key A keyed state.
     * @param digest_bytes The 32-byte digest.
     * @param extra_entropy Empty, or 32 bytes the caller keeps and wipes.
     * @param signature_output r then s, low S.
     * @return Nothing; `backend_failure`, for extra entropy of another size too (libsecp256k1
     * reads 32 bytes of it).
     */
    [[nodiscard]] static boost::system::result<void> sign(
        key_state const& signing_key,
        std::span<std::uint8_t const, backend::secp256k1_element_size> digest_bytes,
        std::span<std::uint8_t const> extra_entropy,
        std::span<std::uint8_t, backend::secp256k1_signature_size> signature_output) noexcept {
        read_canary(WEBCPP_CRYPTO_DETAIL_SECP256K1_CANARY);
        if (!extra_entropy.empty() && extra_entropy.size() != backend::secp256k1_element_size) {
            return error::backend_failure;
        }
        secp256k1_secret secret_bytes;
        static_cast<void>(secp256k1_keypair_sec(signing_key.context, secret_bytes.bytes.data(),
                                                &signing_key.keypair));
        secp256k1_ecdsa_signature signature_value{};
        if (!secp256k1_accepted(
                secp256k1_ecdsa_sign(signing_key.context, &signature_value, digest_bytes.data(),
                                     secret_bytes.bytes.data(), nullptr,
                                     extra_entropy.empty() ? nullptr : extra_entropy.data()))) {
            return error::backend_failure;
        }
        secp256k1_ecdsa_signature_serialize_compact(signing_key.context, signature_output.data(),
                                                    &signature_value);
        return {};
    }

    /**
     * Verifies a signature of a digest; a high S does not verify.
     *
     * @param point_value The signer's point.
     * @param digest_bytes The 32-byte digest.
     * @param signature_bytes r then s.
     * @return Whether it verifies.
     */
    [[nodiscard]] static bool verify(
        point const& point_value,
        std::span<std::uint8_t const, backend::secp256k1_element_size> digest_bytes,
        std::span<std::uint8_t const, backend::secp256k1_signature_size> signature_bytes) noexcept {
        secp256k1_static_entry();
        secp256k1_ecdsa_signature parsed_value{};
        return secp256k1_ecdsa_signature_parse_compact(secp256k1_context_static, &parsed_value,
                                                       signature_bytes.data()) != 0 &&
               secp256k1_ecdsa_verify(secp256k1_context_static, &parsed_value, digest_bytes.data(),
                                      &point_value) != 0;
    }

    /**
     * Whether a compact signature is valid: 0 < r < n and 0 < s < n.
     *
     * @param signature_bytes r then s.
     * @return Whether it is.
     */
    [[nodiscard]] static bool valid_compact(
        std::span<std::uint8_t const, backend::secp256k1_signature_size> signature_bytes) noexcept {
        secp256k1_static_entry();
        secp256k1_ecdsa_signature parsed_value{};
        return secp256k1_parse_compact(signature_bytes, parsed_value);
    }

    /**
     * Whether a compact signature is low S: valid, and s <= (n - 1) / 2.
     *
     * @param signature_bytes r then s.
     * @return Whether it is.
     */
    [[nodiscard]] static bool is_low_s(
        std::span<std::uint8_t const, backend::secp256k1_signature_size> signature_bytes) noexcept {
        secp256k1_static_entry();
        secp256k1_ecdsa_signature parsed_value{};
        if (!secp256k1_parse_compact(signature_bytes, parsed_value)) {
            return false;
        }
        // libsecp256k1 returns 1 when s was high, and writes nothing when the output is null.
        return secp256k1_ecdsa_signature_normalize(secp256k1_context_static, nullptr,
                                                   &parsed_value) == 0;
    }

    /**
     * The low-S form of a compact signature: s replaced by n - s when it is above (n - 1) / 2.
     *
     * @param signature_bytes r then s.
     * @param low_output The low-S 64 bytes.
     * @param was_high Whether s was replaced.
     * @return Whether the signature is valid; nothing is written when it is not.
     */
    [[nodiscard]] static bool low_s(
        std::span<std::uint8_t const, backend::secp256k1_signature_size> signature_bytes,
        std::span<std::uint8_t, backend::secp256k1_signature_size> low_output,
        bool& was_high) noexcept {
        secp256k1_static_entry();
        secp256k1_ecdsa_signature parsed_value{};
        if (!secp256k1_parse_compact(signature_bytes, parsed_value)) {
            return false;
        }
        // libsecp256k1 returns 1 when s was high, and normalizes in place.
        was_high = secp256k1_ecdsa_signature_normalize(secp256k1_context_static, &parsed_value,
                                                       &parsed_value) != 0;
        secp256k1_ecdsa_signature_serialize_compact(secp256k1_context_static, low_output.data(),
                                                    &parsed_value);
        return true;
    }

    /**
     * A valid compact signature's strict DER.
     *
     * @param signature_bytes r then s.
     * @param der_output 72 bytes, the longest strict DER.
     * @param der_size The size written; 0 should libsecp256k1 write none, which a valid signature
     * and 72 bytes cannot cause.
     * @return Whether the signature is valid; nothing is written when it is not.
     */
    [[nodiscard]] static bool to_der(
        std::span<std::uint8_t const, backend::secp256k1_signature_size> signature_bytes,
        std::span<std::uint8_t, backend::secp256k1_der_max_size> der_output,
        std::size_t& der_size) noexcept {
        secp256k1_static_entry();
        secp256k1_ecdsa_signature parsed_value{};
        if (!secp256k1_parse_compact(signature_bytes, parsed_value)) {
            return false;
        }
        der_size = der_output.size();
        if (secp256k1_ecdsa_signature_serialize_der(secp256k1_context_static, der_output.data(),
                                                    &der_size, &parsed_value) == 0) {
            der_size = 0;
        }
        return true;
    }

    /**
     * The compact form of a strict DER signature.
     *
     * @param der_bytes The DER, exactly.
     * @param signature_output r then s.
     * @return Whether it is strict DER of a valid signature: r and s not zero, which is how
     * libsecp256k1's parser gives a number not below the group order.
     */
    [[nodiscard]] static bool from_der(
        std::span<std::uint8_t const> der_bytes,
        std::span<std::uint8_t, backend::secp256k1_signature_size> signature_output) noexcept {
        secp256k1_static_entry();
        // An empty view's data may be null, which libsecp256k1's parser takes for a misuse.
        if (der_bytes.empty()) {
            return false;
        }
        secp256k1_ecdsa_signature parsed_value{};
        if (secp256k1_ecdsa_signature_parse_der(secp256k1_context_static, &parsed_value,
                                                der_bytes.data(), der_bytes.size()) == 0) {
            return false;
        }
        std::array<std::uint8_t, backend::secp256k1_signature_size> compact_bytes{};
        secp256k1_ecdsa_signature_serialize_compact(secp256k1_context_static, compact_bytes.data(),
                                                    &parsed_value);
        std::span<std::uint8_t const, backend::secp256k1_signature_size> const compact_view(
            compact_bytes);
        if (!secp256k1_nonzero(compact_view.first<32>()) ||
            !secp256k1_nonzero(compact_view.last<32>())) {
            return false;
        }
        std::ranges::copy(compact_bytes, signature_output.begin());
        return true;
    }
};

/** BIP340's Schnorr signatures: signing with the key pair's context, verifying on the static one.
 */
template <>
struct secp256k1_engine<backend::secp256k1_capabilities::schnorr, backends::secp256k1> {
    /** The key pair's state, which signing reads. */
    using key_state = secp256k1_key_state;
    /** A BIP340 x-only key, libsecp256k1's. */
    using xonly_point = secp256k1_xonly_pubkey;

    /**
     * Signs a message of any length with the caller's auxiliary randomness, read in place.
     *
     * @param signing_key A keyed state.
     * @param message_bytes The message.
     * @param auxiliary_random 32 bytes the caller keeps and wipes.
     * @param signature_output BIP340's 64 bytes.
     * @return Nothing; `backend_failure`.
     */
    [[nodiscard]] static boost::system::result<void> sign(
        key_state const& signing_key, std::span<std::uint8_t const> message_bytes,
        std::span<std::uint8_t const, backend::secp256k1_element_size> auxiliary_random,
        std::span<std::uint8_t, backend::secp256k1_signature_size> signature_output) noexcept {
        read_canary(WEBCPP_CRYPTO_DETAIL_SECP256K1_CANARY);
        secp256k1_schnorrsig_extraparams extra_parameters = SECP256K1_SCHNORRSIG_EXTRAPARAMS_INIT;
        // libsecp256k1's parameter is void*, and BIP340's nonce function only reads it.
        // NOLINTNEXTLINE(cppcoreguidelines-pro-type-const-cast): see above
        extra_parameters.ndata = const_cast<std::uint8_t*>(auxiliary_random.data());
        if (!secp256k1_accepted(secp256k1_schnorrsig_sign_custom(
                signing_key.context, signature_output.data(), message_bytes.data(),
                message_bytes.size(), &signing_key.keypair, &extra_parameters))) {
            return error::backend_failure;
        }
        return {};
    }

    /**
     * Verifies a signature against an x-only key.
     *
     * @param xonly_value The signer's x-only key.
     * @param message_bytes The message.
     * @param signature_bytes BIP340's 64 bytes.
     * @return Whether it verifies.
     */
    [[nodiscard]] static bool verify(
        xonly_point const& xonly_value, std::span<std::uint8_t const> message_bytes,
        std::span<std::uint8_t const, backend::secp256k1_signature_size> signature_bytes) noexcept {
        secp256k1_static_entry();
        return secp256k1_schnorrsig_verify(secp256k1_context_static, signature_bytes.data(),
                                           message_bytes.data(), message_bytes.size(),
                                           &xonly_value) != 0;
    }
};

/** Recoverable ECDSA: signing with the key pair's context, recovery on the static one. */
template <>
struct secp256k1_engine<backend::secp256k1_capabilities::recoverable, backends::secp256k1> {
    /** The key pair's state, which signing reads. */
    using key_state = secp256k1_key_state;
    /** A public point, libsecp256k1's. */
    using point = secp256k1_pubkey;

    /**
     * Signs a digest, RFC 6979's nonce, low S, with the recovery id.
     *
     * @param signing_key A keyed state.
     * @param digest_bytes The 32-byte digest.
     * @param signature_output r, s, then the id 0 to 3.
     * @return Nothing; `backend_failure`.
     */
    [[nodiscard]] static boost::system::result<void> sign(
        key_state const& signing_key,
        std::span<std::uint8_t const, backend::secp256k1_element_size> digest_bytes,
        std::span<std::uint8_t, backend::secp256k1_recoverable_size> signature_output) noexcept {
        read_canary(WEBCPP_CRYPTO_DETAIL_SECP256K1_CANARY);
        secp256k1_secret secret_bytes;
        static_cast<void>(secp256k1_keypair_sec(signing_key.context, secret_bytes.bytes.data(),
                                                &signing_key.keypair));
        secp256k1_ecdsa_recoverable_signature signature_value{};
        if (!secp256k1_accepted(secp256k1_ecdsa_sign_recoverable(
                signing_key.context, &signature_value, digest_bytes.data(),
                secret_bytes.bytes.data(), nullptr, nullptr))) {
            return error::backend_failure;
        }
        int recovery_id = 0;
        secp256k1_ecdsa_recoverable_signature_serialize_compact(
            signing_key.context, signature_output.data(), &recovery_id, &signature_value);
        signature_output[backend::secp256k1_signature_size] =
            static_cast<std::uint8_t>(recovery_id);
        return {};
    }

    /**
     * The point that made a signature of a digest. It reads no S rule of its own: the caller
     * refuses a high S first.
     *
     * @param signature_bytes r, s, then the recovery id.
     * @param digest_bytes The 32-byte digest.
     * @param point_output The point recovered.
     * @return Whether one is: false for an id above 3 (libsecp256k1's ARG_CHECK, whose callback
     * aborts, is never reached), an r or an s not below the group order, or no point.
     */
    [[nodiscard]] static bool recover(
        std::span<std::uint8_t const, backend::secp256k1_recoverable_size> signature_bytes,
        std::span<std::uint8_t const, backend::secp256k1_element_size> digest_bytes,
        point& point_output) noexcept {
        int const recovery_id = signature_bytes[backend::secp256k1_signature_size];
        if (recovery_id > 3) {
            return false;
        }
        secp256k1_static_entry();
        secp256k1_ecdsa_recoverable_signature parsed_value{};
        return secp256k1_ecdsa_recoverable_signature_parse_compact(
                   secp256k1_context_static, &parsed_value, signature_bytes.data(), recovery_id) !=
                   0 &&
               secp256k1_ecdsa_recover(secp256k1_context_static, &point_output, &parsed_value,
                                       digest_bytes.data()) != 0;
    }
};

/** ECDH with the key pair's context, in libsecp256k1's three outputs. */
template <>
struct secp256k1_engine<backend::secp256k1_capabilities::ecdh, backends::secp256k1> {
    /** The key pair's state. */
    using key_state = secp256k1_key_state;
    /** A public point, libsecp256k1's. */
    using point = secp256k1_pubkey;

    /**
     * The shared point's x coordinate, unhashed.
     *
     * @param agreeing_key A keyed state.
     * @param peer_point The peer's point.
     * @param shared_output 32 secret bytes.
     * @return Nothing; `backend_failure`.
     */
    [[nodiscard]] static boost::system::result<void> shared_x(
        key_state const& agreeing_key, point const& peer_point,
        std::span<std::uint8_t, backend::secp256k1_element_size> shared_output) noexcept {
        return shared(agreeing_key, peer_point, shared_output.data(),
                      webcpp_crypto_detail_secp256k1_copy_x);
    }

    /**
     * libsecp256k1's default: the SHA-256 of the compressed shared point.
     *
     * @param agreeing_key A keyed state.
     * @param peer_point The peer's point.
     * @param shared_output 32 secret bytes.
     * @return Nothing; `backend_failure`.
     */
    [[nodiscard]] static boost::system::result<void> shared_hashed(
        key_state const& agreeing_key, point const& peer_point,
        std::span<std::uint8_t, backend::secp256k1_element_size> shared_output) noexcept {
        return shared(agreeing_key, peer_point, shared_output.data(), nullptr);
    }

    /**
     * The shared point, SEC1 uncompressed.
     *
     * @param agreeing_key A keyed state.
     * @param peer_point The peer's point.
     * @param point_output 65 secret bytes.
     * @return Nothing; `backend_failure`.
     */
    [[nodiscard]] static boost::system::result<void> shared_point(
        key_state const& agreeing_key, point const& peer_point,
        std::span<std::uint8_t, backend::secp256k1_uncompressed_size> point_output) noexcept {
        return shared(agreeing_key, peer_point, point_output.data(),
                      webcpp_crypto_detail_secp256k1_copy_point);
    }

private:
    /**
     * ECDH, its output written by `hash_function`: libsecp256k1's SHA-256 when it is null.
     *
     * @return Nothing; `backend_failure`, which a valid key pair and a valid point cannot cause.
     */
    [[nodiscard]] static boost::system::result<void> shared(
        key_state const& agreeing_key, point const& peer_point, unsigned char* output_bytes,
        secp256k1_ecdh_hash_function hash_function) noexcept {
        read_canary(WEBCPP_CRYPTO_DETAIL_SECP256K1_CANARY);
        secp256k1_secret secret_bytes;
        static_cast<void>(secp256k1_keypair_sec(agreeing_key.context, secret_bytes.bytes.data(),
                                                &agreeing_key.keypair));
        if (!secp256k1_accepted(secp256k1_ecdh(agreeing_key.context, output_bytes, &peer_point,
                                               secret_bytes.bytes.data(), hash_function,
                                               nullptr))) {
            return error::backend_failure;
        }
        return {};
    }
};

/**
 * The tweaks on the static context, but the key pair's own, on its context; and the sum of points.
 */
template <>
struct secp256k1_engine<backend::secp256k1_capabilities::tweak, backends::secp256k1> {
    /** The key pair's state, which `key_xonly_add` tweaks. */
    using key_state = secp256k1_key_state;
    /** A public point, libsecp256k1's. */
    using point = secp256k1_pubkey;
    /** A BIP340 x-only key, libsecp256k1's. */
    using xonly_point = secp256k1_xonly_pubkey;

    /**
     * A secret key plus a tweak modulo the group order.
     *
     * @return Nothing; `invalid_secret_key` for a key zero or not below n, then for a tweak not
     * below n or a sum of zero.
     */
    [[nodiscard]] static boost::system::result<void> secret_add(
        std::span<std::uint8_t const, backend::secp256k1_element_size> secret_bytes,
        std::span<std::uint8_t const, backend::secp256k1_element_size> tweak_bytes,
        std::span<std::uint8_t, backend::secp256k1_element_size> secret_output) noexcept {
        return tweaked_secret(secret_bytes, tweak_bytes.data(), secp256k1_ec_seckey_tweak_add,
                              secret_output);
    }

    /**
     * A secret key times a tweak modulo the group order.
     *
     * @return Nothing; `invalid_secret_key` for a key zero or not below n, then for a tweak zero
     * or not below n.
     */
    [[nodiscard]] static boost::system::result<void> secret_mul(
        std::span<std::uint8_t const, backend::secp256k1_element_size> secret_bytes,
        std::span<std::uint8_t const, backend::secp256k1_element_size> tweak_bytes,
        std::span<std::uint8_t, backend::secp256k1_element_size> secret_output) noexcept {
        return tweaked_secret(secret_bytes, tweak_bytes.data(), secp256k1_ec_seckey_tweak_mul,
                              secret_output);
    }

    /**
     * The group order minus a secret key.
     *
     * @return Nothing; `invalid_secret_key` for a key zero or not below n.
     */
    [[nodiscard]] static boost::system::result<void> secret_negate(
        std::span<std::uint8_t const, backend::secp256k1_element_size> secret_bytes,
        std::span<std::uint8_t, backend::secp256k1_element_size> secret_output) noexcept {
        return tweaked_secret(secret_bytes, nullptr, nullptr, secret_output);
    }

    /**
     * P + t*G, in place; P is unchanged on a refusal.
     *
     * @return Whether it is a point: false for a tweak not below n or a sum at infinity.
     */
    [[nodiscard]] static bool point_add(
        point& point_value,
        std::span<std::uint8_t const, backend::secp256k1_element_size> tweak_bytes) noexcept {
        secp256k1_static_entry();
        point tweaked_point = point_value;
        if (secp256k1_ec_pubkey_tweak_add(secp256k1_context_static, &tweaked_point,
                                          tweak_bytes.data()) == 0) {
            return false;
        }
        point_value = tweaked_point;
        return true;
    }

    /**
     * t*P, in place; P is unchanged on a refusal.
     *
     * @return Whether it is a point: false for a tweak zero or not below n.
     */
    [[nodiscard]] static bool point_mul(
        point& point_value,
        std::span<std::uint8_t const, backend::secp256k1_element_size> tweak_bytes) noexcept {
        secp256k1_static_entry();
        point tweaked_point = point_value;
        if (secp256k1_ec_pubkey_tweak_mul(secp256k1_context_static, &tweaked_point,
                                          tweak_bytes.data()) == 0) {
            return false;
        }
        point_value = tweaked_point;
        return true;
    }

    /**
     * -P, in place.
     *
     * @return Whether libsecp256k1 negated it, which it always does for a valid point (v0.8.0).
     */
    [[nodiscard]] static bool point_negate(point& point_value) noexcept {
        secp256k1_static_entry();
        return secp256k1_accepted(
            secp256k1_ec_pubkey_negate(secp256k1_context_static, &point_value));
    }

    /**
     * An x-only key tweaked by t: the x-only key of P + t*G and the parity of its y.
     *
     * @return Whether it is a key: false for a tweak not below n, or no key.
     */
    [[nodiscard]] static bool xonly_add(
        xonly_point const& xonly_value,
        std::span<std::uint8_t const, backend::secp256k1_element_size> tweak_bytes,
        xonly_point& xonly_output, int& parity_output) noexcept {
        secp256k1_static_entry();
        point tweaked_point{};
        if (secp256k1_xonly_pubkey_tweak_add(secp256k1_context_static, &tweaked_point, &xonly_value,
                                             tweak_bytes.data()) == 0) {
            return false;
        }
        // libsecp256k1 returns 1 always: every valid point has an x-only form.
        static_cast<void>(secp256k1_xonly_pubkey_from_pubkey(
            secp256k1_context_static, &xonly_output, &parity_output, &tweaked_point));
        return true;
    }

    /**
     * Whether `tweaked_value` with `tweaked_parity` is `xonly_value` tweaked by t: BIP341's check
     * of an output key against its internal key.
     *
     * @return Whether it is.
     */
    [[nodiscard]] static bool xonly_check(
        xonly_point const& xonly_value,
        std::span<std::uint8_t const, backend::secp256k1_element_size> tweak_bytes,
        xonly_point const& tweaked_value, int tweaked_parity) noexcept {
        secp256k1_static_entry();
        std::array<std::uint8_t, backend::secp256k1_element_size> tweaked_bytes{};
        // libsecp256k1 returns 1 always: every key here is valid.
        static_cast<void>(secp256k1_xonly_pubkey_serialize(secp256k1_context_static,
                                                           tweaked_bytes.data(), &tweaked_value));
        return secp256k1_xonly_pubkey_tweak_add_check(secp256k1_context_static,
                                                      tweaked_bytes.data(), tweaked_parity,
                                                      &xonly_value, tweak_bytes.data()) != 0;
    }

    /**
     * The key pair tweaked in place, its x-only key P becoming P + t*G and its secret following.
     *
     * @param keyed_state A keyed state.
     * @param tweak_bytes t.
     * @return Whether libsecp256k1 accepted, marked public: false for a tweak not below n or no
     * key, after which the caller resets the state.
     */
    [[nodiscard]] static bool key_xonly_add(
        key_state& keyed_state,
        std::span<std::uint8_t const, backend::secp256k1_element_size> tweak_bytes) noexcept {
        read_canary(WEBCPP_CRYPTO_DETAIL_SECP256K1_CANARY);
        return secp256k1_accepted(secp256k1_keypair_xonly_tweak_add(
            keyed_state.context, &keyed_state.keypair, tweak_bytes.data()));
    }

    /**
     * The sum of points, over an array of pointers the caller carved.
     *
     * @param point_pointers At least one.
     * @param point_output The sum.
     * @return Whether it is a point: false for a sum at infinity.
     */
    [[nodiscard]] static bool combine(std::span<point const* const> point_pointers,
                                      point& point_output) noexcept {
        secp256k1_static_entry();
        return secp256k1_ec_pubkey_combine(secp256k1_context_static, &point_output,
                                           point_pointers.data(), point_pointers.size()) != 0;
    }

private:
    /** libsecp256k1's tweak of a secret key: `secp256k1_ec_seckey_tweak_*`. */
    using secret_tweak = int (*)(secp256k1_context const*, unsigned char*, unsigned char const*);

    /**
     * A secret key tweaked in a wiped copy, then copied out.
     *
     * @param secret_bytes The key.
     * @param tweak_bytes The tweak, or null for a negation.
     * @param tweak_function libsecp256k1's tweak, used when `tweak_bytes` is not null.
     * @param secret_output The key tweaked, written on success.
     * @return Nothing; `invalid_secret_key`.
     */
    [[nodiscard]] static boost::system::result<void> tweaked_secret(
        std::span<std::uint8_t const, backend::secp256k1_element_size> secret_bytes,
        unsigned char const* tweak_bytes, secret_tweak tweak_function,
        std::span<std::uint8_t, backend::secp256k1_element_size> secret_output) noexcept {
        secp256k1_static_entry();
        // The key is checked first, so that a refusal names the input that was wrong.
        if (!secp256k1_accepted(
                secp256k1_ec_seckey_verify(secp256k1_context_static, secret_bytes.data()))) {
            return error::invalid_secret_key;
        }
        secp256k1_secret working_copy;
        std::ranges::copy(secret_bytes, working_copy.bytes.begin());
        int const tweak_status =
            tweak_bytes == nullptr
                ? secp256k1_ec_seckey_negate(secp256k1_context_static, working_copy.bytes.data())
                : tweak_function(secp256k1_context_static, working_copy.bytes.data(), tweak_bytes);
        if (!secp256k1_accepted(tweak_status)) {
            return error::invalid_secret_key;
        }
        std::ranges::copy(working_copy.bytes, secret_output.begin());
        return {};
    }
};

/** ElligatorSwift: the encodings on the static context, the key pair's on its context. */
template <>
struct secp256k1_engine<backend::secp256k1_capabilities::ellswift, backends::secp256k1> {
    /** The key pair's state. */
    using key_state = secp256k1_key_state;
    /** A public point, libsecp256k1's. */
    using point = secp256k1_pubkey;

    /**
     * One of a point's encodings, chosen by the randomness.
     *
     * @param point_value A valid point.
     * @param randomness_bytes 32 fresh bytes.
     * @param encoding_output 64 bytes.
     */
    static void encode(
        point const& point_value,
        std::span<std::uint8_t const, backend::secp256k1_element_size> randomness_bytes,
        std::span<std::uint8_t, backend::secp256k1_ellswift_size> encoding_output) noexcept {
        secp256k1_static_entry();
        // libsecp256k1 returns 1 always: every valid point has encodings.
        static_cast<void>(secp256k1_ellswift_encode(secp256k1_context_static,
                                                    encoding_output.data(), &point_value,
                                                    randomness_bytes.data()));
    }

    /**
     * The point of any 64 bytes.
     *
     * @param encoding_bytes 64 bytes.
     * @param point_output The point.
     */
    static void decode(
        std::span<std::uint8_t const, backend::secp256k1_ellswift_size> encoding_bytes,
        point& point_output) noexcept {
        secp256k1_static_entry();
        // libsecp256k1 returns 1 always: ElligatorSwift maps every 64 bytes to a point.
        static_cast<void>(secp256k1_ellswift_decode(secp256k1_context_static, &point_output,
                                                    encoding_bytes.data()));
    }

    /**
     * The encoding of the key pair's public key, made from its secret.
     *
     * @return Nothing; `backend_failure`.
     */
    [[nodiscard]] static boost::system::result<void> create(
        key_state const& keyed_state,
        std::span<std::uint8_t const, backend::secp256k1_element_size> randomness_bytes,
        std::span<std::uint8_t, backend::secp256k1_ellswift_size> encoding_output) noexcept {
        read_canary(WEBCPP_CRYPTO_DETAIL_SECP256K1_CANARY);
        secp256k1_secret secret_bytes;
        static_cast<void>(secp256k1_keypair_sec(keyed_state.context, secret_bytes.bytes.data(),
                                                &keyed_state.keypair));
        // The key pair's secret is valid: libsecp256k1 refuses only one that is not.
        if (!secp256k1_accepted(
                secp256k1_ellswift_create(keyed_state.context, encoding_output.data(),
                                          secret_bytes.bytes.data(), randomness_bytes.data()))) {
            return error::backend_failure;
        }
        return {};
    }

    /**
     * BIP 324's shared secret of the two encodings, with the key pair's secret.
     *
     * @param responder_side Whether the key pair is the responder.
     * @return Nothing; `backend_failure`.
     */
    [[nodiscard]] static boost::system::result<void> xdh(
        key_state const& keyed_state,
        std::span<std::uint8_t const, backend::secp256k1_ellswift_size> initiator_encoding,
        std::span<std::uint8_t const, backend::secp256k1_ellswift_size> responder_encoding,
        bool responder_side,
        std::span<std::uint8_t, backend::secp256k1_element_size> shared_output) noexcept {
        read_canary(WEBCPP_CRYPTO_DETAIL_SECP256K1_CANARY);
        secp256k1_secret secret_bytes;
        static_cast<void>(secp256k1_keypair_sec(keyed_state.context, secret_bytes.bytes.data(),
                                                &keyed_state.keypair));
        // The secret is valid and BIP 324's hash never fails: libsecp256k1 returns 1.
        if (!secp256k1_accepted(secp256k1_ellswift_xdh(
                keyed_state.context, shared_output.data(), initiator_encoding.data(),
                responder_encoding.data(), secret_bytes.bytes.data(), responder_side ? 1 : 0,
                secp256k1_ellswift_xdh_hash_function_bip324, nullptr))) {
            return error::backend_failure;
        }
        return {};
    }
};

/**
 * MuSig2 (BIP327) over libsecp256k1's objects: the static context, but nonce generation and
 * partial signing, which use the key pair's context.
 */
template <>
struct secp256k1_engine<backend::secp256k1_capabilities::musig, backends::secp256k1> {
    /** The key pair's state. */
    using key_state = secp256k1_key_state;
    /** A public point, libsecp256k1's. */
    using point = secp256k1_pubkey;
    /** The key aggregation cache: the aggregate key and its tweaks. */
    using key_cache = secp256k1_musig_keyagg_cache;
    /** A public nonce. */
    using public_nonce = secp256k1_musig_pubnonce;
    /** The aggregate nonce. */
    using aggregate_nonce = secp256k1_musig_aggnonce;
    /** A signing session. */
    using session = secp256k1_musig_session;
    /** A partial signature. */
    using partial_signature = secp256k1_musig_partial_sig;
    /** A secret nonce: its magic, two secret scalars and the signer's point. */
    using secret_nonce = secp256k1_musig_secnonce;

    /**
     * Aggregates the signers' points.
     *
     * @param point_pointers At least one.
     * @param cache_output The cache.
     * @return Whether libsecp256k1 aggregated them.
     */
    [[nodiscard]] static bool key_aggregate(std::span<point const* const> point_pointers,
                                            key_cache& cache_output) noexcept {
        secp256k1_static_entry();
        return secp256k1_musig_pubkey_agg(secp256k1_context_static, nullptr, &cache_output,
                                          point_pointers.data(), point_pointers.size()) != 0;
    }

    /**
     * The aggregate as a full point, the tweaks included.
     *
     * @param cache_value A cache `key_aggregate` made.
     * @param point_output The point.
     */
    static void aggregate_point(key_cache const& cache_value, point& point_output) noexcept {
        secp256k1_static_entry();
        // The cache is valid: libsecp256k1 returns 1. The status is named and dropped, since
        // GCC's warn_unused_result does not yield to a cast to void.
        int const get_status =
            secp256k1_musig_pubkey_get(secp256k1_context_static, &point_output, &cache_value);
        static_cast<void>(get_status);
    }

    /**
     * A plain tweak of the aggregate (BIP 327's ApplyTweak, is_xonly false).
     *
     * @return Whether libsecp256k1 tweaked it: false for a tweak not below n or a result at
     * infinity, after which the cache is unchanged.
     */
    [[nodiscard]] static bool tweak_add(
        key_cache& cache_value,
        std::span<std::uint8_t const, backend::secp256k1_element_size> tweak_bytes) noexcept {
        secp256k1_static_entry();
        return secp256k1_musig_pubkey_ec_tweak_add(secp256k1_context_static, nullptr, &cache_value,
                                                   tweak_bytes.data()) != 0;
    }

    /**
     * An x-only tweak of the aggregate (BIP 327's ApplyTweak, is_xonly true).
     *
     * @return Whether libsecp256k1 tweaked it, as `tweak_add`.
     */
    [[nodiscard]] static bool tweak_xonly_add(
        key_cache& cache_value,
        std::span<std::uint8_t const, backend::secp256k1_element_size> tweak_bytes) noexcept {
        secp256k1_static_entry();
        return secp256k1_musig_pubkey_xonly_tweak_add(secp256k1_context_static, nullptr,
                                                      &cache_value, tweak_bytes.data()) != 0;
    }

    /**
     * A nonce pair from the session's randomness, which libsecp256k1 zeroes once it is used.
     *
     * @param signing_key A keyed state.
     * @param session_random 32 fresh bytes, zeroed.
     * @param message_bytes Empty, or the 32-byte message.
     * @param cache_value The signers' cache.
     * @param extra_input Empty, or 32 bytes.
     * @param secret_output The secret nonce.
     * @param public_output The public nonce.
     * @return Nothing; `backend_failure`.
     */
    [[nodiscard]] static boost::system::result<void> nonce_generate(
        key_state const& signing_key,
        std::span<std::uint8_t, backend::secp256k1_element_size> session_random,
        std::span<std::uint8_t const> message_bytes, key_cache const& cache_value,
        std::span<std::uint8_t const> extra_input, secret_nonce& secret_output,
        public_nonce& public_output) noexcept {
        read_canary(WEBCPP_CRYPTO_DETAIL_SECP256K1_CANARY);
        secp256k1_secret secret_bytes;
        static_cast<void>(secp256k1_keypair_sec(signing_key.context, secret_bytes.bytes.data(),
                                                &signing_key.keypair));
        point const signer_point = secp256k1_public_point(signing_key.context, signing_key.keypair);
        if (!secp256k1_accepted(secp256k1_musig_nonce_gen(
                signing_key.context, &secret_output, &public_output, session_random.data(),
                secret_bytes.bytes.data(), &signer_point,
                message_bytes.empty() ? nullptr : message_bytes.data(), &cache_value,
                extra_input.empty() ? nullptr : extra_input.data()))) {
            return error::backend_failure;
        }
        return {};
    }

    /**
     * Sums the public nonces.
     *
     * @param nonce_pointers At least one.
     * @param aggregate_output The sum.
     * @return Whether libsecp256k1 summed them.
     */
    [[nodiscard]] static bool nonce_aggregate(std::span<public_nonce const* const> nonce_pointers,
                                              aggregate_nonce& aggregate_output) noexcept {
        secp256k1_static_entry();
        return secp256k1_musig_nonce_agg(secp256k1_context_static, &aggregate_output,
                                         nonce_pointers.data(), nonce_pointers.size()) != 0;
    }

    /**
     * The session of a message under the aggregate nonce and key.
     *
     * @return Whether libsecp256k1 made it.
     */
    [[nodiscard]] static bool nonce_process(
        aggregate_nonce const& aggregate_value,
        std::span<std::uint8_t const, backend::secp256k1_element_size> message_bytes,
        key_cache const& cache_value, session& session_output) noexcept {
        secp256k1_static_entry();
        return secp256k1_musig_nonce_process(secp256k1_context_static, &session_output,
                                             &aggregate_value, message_bytes.data(),
                                             &cache_value) != 0;
    }

    /**
     * The signer's partial signature, which consumes the secret nonce (libsecp256k1 zeroes it).
     *
     * @return Nothing; `backend_failure`.
     */
    [[nodiscard]] static boost::system::result<void> partial_sign(
        key_state const& signing_key, secret_nonce& secret_value, key_cache const& cache_value,
        session const& session_value, partial_signature& partial_output) noexcept {
        read_canary(WEBCPP_CRYPTO_DETAIL_SECP256K1_CANARY);
        if (!secp256k1_accepted(secp256k1_musig_partial_sign(signing_key.context, &partial_output,
                                                             &secret_value, &signing_key.keypair,
                                                             &cache_value, &session_value))) {
            return error::backend_failure;
        }
        return {};
    }

    /**
     * Whether a signer's partial signature verifies.
     *
     * @return Whether it does.
     */
    [[nodiscard]] static bool partial_verify(partial_signature const& partial_value,
                                             public_nonce const& public_value,
                                             point const& point_value, key_cache const& cache_value,
                                             session const& session_value) noexcept {
        secp256k1_static_entry();
        return secp256k1_musig_partial_sig_verify(secp256k1_context_static, &partial_value,
                                                  &public_value, &point_value, &cache_value,
                                                  &session_value) != 0;
    }

    /**
     * The final BIP340 signature of the partial signatures.
     *
     * @return Whether libsecp256k1 aggregated them.
     */
    [[nodiscard]] static bool partial_aggregate(
        session const& session_value, std::span<partial_signature const* const> partial_pointers,
        std::span<std::uint8_t, backend::secp256k1_signature_size> signature_output) noexcept {
        secp256k1_static_entry();
        return secp256k1_musig_partial_sig_agg(secp256k1_context_static, signature_output.data(),
                                               &session_value, partial_pointers.data(),
                                               partial_pointers.size()) != 0;
    }

    /** Parses a public nonce. @return Whether it is one. */
    [[nodiscard]] static bool parse(
        std::span<std::uint8_t const, backend::secp256k1_musig_nonce_size> nonce_bytes,
        public_nonce& public_output) noexcept {
        secp256k1_static_entry();
        return secp256k1_musig_pubnonce_parse(secp256k1_context_static, &public_output,
                                              nonce_bytes.data()) != 0;
    }

    /** A public nonce's 66 bytes. */
    static void serialize(
        public_nonce const& public_value,
        std::span<std::uint8_t, backend::secp256k1_musig_nonce_size> nonce_output) noexcept {
        secp256k1_static_entry();
        // A parsed or made nonce always serialises: libsecp256k1 returns 1.
        static_cast<void>(secp256k1_musig_pubnonce_serialize(secp256k1_context_static,
                                                             nonce_output.data(), &public_value));
    }

    /** Parses an aggregate nonce. @return Whether it is one. */
    [[nodiscard]] static bool parse(
        std::span<std::uint8_t const, backend::secp256k1_musig_nonce_size> nonce_bytes,
        aggregate_nonce& aggregate_output) noexcept {
        secp256k1_static_entry();
        return secp256k1_musig_aggnonce_parse(secp256k1_context_static, &aggregate_output,
                                              nonce_bytes.data()) != 0;
    }

    /** An aggregate nonce's 66 bytes. */
    static void serialize(
        aggregate_nonce const& aggregate_value,
        std::span<std::uint8_t, backend::secp256k1_musig_nonce_size> nonce_output) noexcept {
        secp256k1_static_entry();
        // A parsed or summed nonce always serialises: libsecp256k1 returns 1.
        static_cast<void>(secp256k1_musig_aggnonce_serialize(
            secp256k1_context_static, nonce_output.data(), &aggregate_value));
    }

    /** Parses a partial signature. @return Whether it is one. */
    [[nodiscard]] static bool parse(
        std::span<std::uint8_t const, backend::secp256k1_element_size> signature_bytes,
        partial_signature& partial_output) noexcept {
        secp256k1_static_entry();
        return secp256k1_musig_partial_sig_parse(secp256k1_context_static, &partial_output,
                                                 signature_bytes.data()) != 0;
    }

    /** A partial signature's 32 bytes. */
    static void serialize(
        partial_signature const& partial_value,
        std::span<std::uint8_t, backend::secp256k1_element_size> signature_output) noexcept {
        secp256k1_static_entry();
        // A parsed or made partial signature always serialises: libsecp256k1 returns 1.
        static_cast<void>(secp256k1_musig_partial_sig_serialize(
            secp256k1_context_static, signature_output.data(), &partial_value));
    }
};

/**
 * Silent payments (BIP352) over libsecp256k1's objects: the sender's outputs, the labels and the
 * scan on the key pair's context, the rest on the static one.
 */
template <>
struct secp256k1_engine<backend::secp256k1_capabilities::silent_payments, backends::secp256k1> {
    /** The key pair's state. */
    using key_state = secp256k1_key_state;
    /** A public point, libsecp256k1's. */
    using point = secp256k1_pubkey;
    /** A BIP340 x-only key, libsecp256k1's. */
    using xonly_point = secp256k1_xonly_pubkey;
    /** A recipient: its scan and spend points and its index. */
    using recipient = secp256k1_silentpayments_recipient;
    /** The summary of a transaction's inputs. */
    using summary = secp256k1_silentpayments_prevouts_summary;
    /** An output a scan found. */
    using found_output = secp256k1_silentpayments_found_output;
    /** What the sender's outputs take of a taproot input: its key pair. */
    using key_handle = secp256k1_keypair const*;
    /** What a scan with labels calls back through. */
    using label_lookup = secp256k1_label_context;

    /** The most outputs one scan key's group may hold (BIP 352's limit). */
    static constexpr std::size_t group_limit = SECP256K1_SILENTPAYMENTS_RECIPIENT_GROUP_LIMIT;

    /**
     * A taproot input's handle.
     *
     * @param keyed_state A keyed state.
     * @return Its key pair.
     */
    [[nodiscard]] static key_handle key_handle_of(key_state const& keyed_state) noexcept {
        return &keyed_state.keypair;
    }

    /**
     * A recipient.
     *
     * @param scan_point The scan key.
     * @param spend_point The spend key.
     * @param recipient_index Its index among the outputs.
     * @param recipient_output The recipient.
     */
    static void make_recipient(point const& scan_point, point const& spend_point,
                               std::size_t recipient_index, recipient& recipient_output) noexcept {
        recipient_output = recipient{
            .scan_pubkey = scan_point,
            .spend_pubkey = spend_point,
            .index = recipient_index,
        };
    }

    /**
     * The sender's outputs, on the first input's context.
     *
     * @param first_input The first input's state, keyed.
     * @param output_pointers One per recipient.
     * @param recipient_pointers The recipients, sorted in place.
     * @param outpoint_bytes The smallest outpoint.
     * @param taproot_handles The taproot inputs; empty with a null data, as libsecp256k1 requires.
     * @param plain_secrets The plain inputs' secrets; empty with a null data, likewise.
     * @return Whether libsecp256k1 accepted, marked public: false for a sum of zero, or a group
     * past the limit (`over_group_limit` tells them apart).
     */
    [[nodiscard]] static bool create_outputs(
        key_state const& first_input, std::span<xonly_point*> output_pointers,
        std::span<recipient const*> recipient_pointers,
        std::span<std::uint8_t const, backend::secp256k1_outpoint_size> outpoint_bytes,
        std::span<key_handle const> taproot_handles,
        std::span<std::uint8_t const* const> plain_secrets) noexcept {
        read_canary(WEBCPP_CRYPTO_DETAIL_SECP256K1_CANARY);
        return secp256k1_accepted(secp256k1_silentpayments_sender_create_outputs(
            first_input.context, output_pointers.data(), recipient_pointers.data(),
            recipient_pointers.size(), outpoint_bytes.data(), taproot_handles.data(),
            taproot_handles.size(), plain_secrets.data(), plain_secrets.size()));
    }

    /**
     * Whether more than `group_limit` recipients share one scan key, which libsecp256k1 refuses as
     * it refuses a sum of zero. The recipients' pointers are sorted in place by scan key, as
     * libsecp256k1 sorts them, and each run of one key is counted: O(n log n), nothing allocated.
     *
     * @param recipient_pointers The recipients' pointers, in the workspace.
     * @return Whether a group is over the limit.
     */
    [[nodiscard]] static bool over_group_limit(
        std::span<recipient const*> recipient_pointers) noexcept {
        read_canary(WEBCPP_CRYPTO_DETAIL_SECP256K1_CANARY);
        auto const scan_key_order = [](recipient const* left_recipient,
                                       recipient const* right_recipient) {
            return secp256k1_ec_pubkey_cmp(secp256k1_context_static, &left_recipient->scan_pubkey,
                                           &right_recipient->scan_pubkey) < 0;
        };
        std::ranges::sort(recipient_pointers, scan_key_order);
        std::size_t group_size = 0;
        for (std::size_t item_index = 0; item_index < recipient_pointers.size(); ++item_index) {
            bool const same_group =
                item_index != 0 &&
                !scan_key_order(recipient_pointers[item_index - 1], recipient_pointers[item_index]);
            group_size = same_group ? group_size + 1 : 1;
            if (group_size > group_limit) {
                return true;
            }
        }
        return false;
    }

    /**
     * A label of the scan key: its point, public, and its tweak.
     *
     * @return Nothing; `backend_failure`.
     */
    [[nodiscard]] static boost::system::result<void> create_label(
        key_state const& scan_key, std::uint32_t label_number,
        std::span<std::uint8_t, backend::secp256k1_compressed_size> label_output,
        std::span<std::uint8_t, backend::secp256k1_element_size> tweak_output) noexcept {
        read_canary(WEBCPP_CRYPTO_DETAIL_SECP256K1_CANARY);
        secp256k1_secret scan_secret;
        static_cast<void>(
            secp256k1_keypair_sec(scan_key.context, scan_secret.bytes.data(), &scan_key.keypair));
        secp256k1_silentpayments_label made_label{};
        if (!secp256k1_accepted(secp256k1_silentpayments_recipient_label_create(
                scan_key.context, &made_label, tweak_output.data(), scan_secret.bytes.data(),
                label_number))) {
            return error::backend_failure;
        }
        // The label's point is public, the labelled address's part; libsecp256k1 made it from the
        // scan key's secret, so it is marked public here (secure::declassify). A made label always
        // serialises: libsecp256k1 returns 1.
        secure::declassify(made_label);
        static_cast<void>(secp256k1_silentpayments_recipient_label_serialize(
            secp256k1_context_static, label_output.data(), &made_label));
        return {};
    }

    /**
     * The spend key with a label.
     *
     * @return Nothing; `invalid_point` for a label that is no point; `invalid_public_key` for a
     * sum at infinity.
     */
    [[nodiscard]] static boost::system::result<void> labeled_spend_key(
        point const& spend_point,
        std::span<std::uint8_t const, backend::secp256k1_compressed_size> label_bytes,
        point& point_output) noexcept {
        secp256k1_static_entry();
        secp256k1_silentpayments_label parsed_label{};
        if (secp256k1_silentpayments_recipient_label_parse(secp256k1_context_static, &parsed_label,
                                                           label_bytes.data()) == 0) {
            return error::invalid_point;
        }
        if (secp256k1_silentpayments_recipient_create_labeled_spend_pubkey(
                secp256k1_context_static, &point_output, &spend_point, &parsed_label) == 0) {
            return error::invalid_public_key;
        }
        return {};
    }

    /**
     * The summary of a transaction's inputs.
     *
     * @param xonly_pointers The taproot inputs' keys; empty with a null data.
     * @param point_pointers The plain inputs' keys; empty with a null data.
     * @return Whether libsecp256k1 made it: false for a sum of zero.
     */
    [[nodiscard]] static bool make_summary(
        std::span<std::uint8_t const, backend::secp256k1_outpoint_size> outpoint_bytes,
        std::span<xonly_point const* const> xonly_pointers,
        std::span<point const* const> point_pointers, summary& summary_output) noexcept {
        secp256k1_static_entry();
        return secp256k1_silentpayments_recipient_prevouts_summary_create(
                   secp256k1_context_static, &summary_output, outpoint_bytes.data(),
                   xonly_pointers.data(), xonly_pointers.size(), point_pointers.data(),
                   point_pointers.size()) != 0;
    }

    /**
     * The recipient's scan, on the scan key pair's context, as a key pair's other functions run,
     * so that libsecp256k1 marks its public values public under the constant-time checkers.
     *
     * @param lookup_context Null for no labels, or the caller's lookup.
     * @return Nothing; `backend_failure`.
     */
    [[nodiscard]] static boost::system::result<void> scan(
        key_state const& scan_key, summary const& summary_value, point const& spend_point,
        std::span<xonly_point const* const> output_pointers,
        std::span<found_output*> found_pointers, std::uint32_t& found_count,
        label_lookup const* lookup_context) noexcept {
        // The self test too, as the curve's scan ran it before this move (review 2.2 M3).
        secp256k1_static_entry();
        secp256k1_secret scan_secret;
        static_cast<void>(
            secp256k1_keypair_sec(scan_key.context, scan_secret.bytes.data(), &scan_key.keypair));
        if (!secp256k1_accepted(secp256k1_silentpayments_recipient_scan_outputs(
                scan_key.context, found_pointers.data(), &found_count, output_pointers.data(),
                output_pointers.size(), scan_secret.bytes.data(), &summary_value, &spend_point,
                lookup_context == nullptr ? nullptr : &webcpp_crypto_detail_secp256k1_label_lookup,
                lookup_context))) {
            return error::backend_failure;
        }
        return {};
    }

    /**
     * A found output's x-only key, 32 bytes.
     *
     * @param found_value An output a scan found.
     * @param key_output 32 bytes.
     */
    static void found_output_key(
        found_output const& found_value,
        std::span<std::uint8_t, backend::secp256k1_element_size> key_output) noexcept {
        secp256k1_static_entry();
        // A found output always serialises: libsecp256k1 returns 1.
        static_cast<void>(secp256k1_xonly_pubkey_serialize(secp256k1_context_static,
                                                           key_output.data(), &found_value.output));
    }

    /**
     * A found output's spend tweak.
     *
     * @param found_value An output a scan found.
     * @return Its 32 secret bytes.
     */
    [[nodiscard]] static std::span<std::uint8_t const, backend::secp256k1_element_size> found_tweak(
        found_output const& found_value) noexcept {
        return {found_value.tweak};
    }

    /**
     * A found output's label, when it was found with one.
     *
     * @param found_value An output a scan found.
     * @param label_output 33 bytes, written when it was.
     * @return Whether it was.
     */
    [[nodiscard]] static bool found_label(
        found_output const& found_value,
        std::span<std::uint8_t, backend::secp256k1_compressed_size> label_output) noexcept {
        if (found_value.found_with_label == 0) {
            return false;
        }
        secp256k1_static_entry();
        // A found label always serialises: libsecp256k1 returns 1.
        static_cast<void>(secp256k1_silentpayments_recipient_label_serialize(
            secp256k1_context_static, label_output.data(), &found_value.label));
        return true;
    }
};

/**
 * The engine of a secp256k1 capability on libsecp256k1, the curve's one backend: what the
 * curve's headers name, after `secp256k1_refuses_others` has refused any other backend.
 *
 * @tparam Capability A tag of `backend::secp256k1_capabilities`.
 */
template <class Capability>
using secp256k1_engine_of = secp256k1_engine<Capability, backends::secp256k1>;

// Every engine meets its capabilities (design D5).
static_assert(backend::secp256k1_import<secp256k1_engine_of<backend::secp256k1_capabilities::key>>);
static_assert(backend::secp256k1_public<secp256k1_engine_of<backend::secp256k1_capabilities::key>>);
static_assert(backend::secp256k1_export<secp256k1_engine_of<backend::secp256k1_capabilities::key>>);
static_assert(
    backend::secp256k1_point<secp256k1_engine_of<backend::secp256k1_capabilities::point>>);
static_assert(
    backend::secp256k1_ecdsa_signing<secp256k1_engine_of<backend::secp256k1_capabilities::ecdsa>>);
static_assert(backend::secp256k1_ecdsa_verifying<
              secp256k1_engine_of<backend::secp256k1_capabilities::ecdsa>>);
static_assert(
    backend::secp256k1_ecdsa_forms<secp256k1_engine_of<backend::secp256k1_capabilities::ecdsa>>);
static_assert(backend::secp256k1_schnorr_signing<
              secp256k1_engine_of<backend::secp256k1_capabilities::schnorr>>);
static_assert(backend::secp256k1_schnorr_verifying<
              secp256k1_engine_of<backend::secp256k1_capabilities::schnorr>>);
static_assert(backend::secp256k1_recoverable<
              secp256k1_engine_of<backend::secp256k1_capabilities::recoverable>>);
static_assert(backend::secp256k1_ecdh<secp256k1_engine_of<backend::secp256k1_capabilities::ecdh>>);
static_assert(
    backend::secp256k1_tweak<secp256k1_engine_of<backend::secp256k1_capabilities::tweak>>);
static_assert(
    backend::secp256k1_ellswift<secp256k1_engine_of<backend::secp256k1_capabilities::ellswift>>);
static_assert(
    backend::secp256k1_musig<secp256k1_engine_of<backend::secp256k1_capabilities::musig>>);
static_assert(backend::secp256k1_silent_payments<
              secp256k1_engine_of<backend::secp256k1_capabilities::silent_payments>>);

// The specialisation markers (design D5, R7): capabilities of the table, counted by
// capabilities_test.
template <>
inline constexpr bool
    specialized_engine_v<secp256k1_engine_of<backend::secp256k1_capabilities::key>> = true;
template <>
inline constexpr bool
    specialized_engine_v<secp256k1_engine_of<backend::secp256k1_capabilities::point>> = true;
template <>
inline constexpr bool
    specialized_engine_v<secp256k1_engine_of<backend::secp256k1_capabilities::ecdsa>> = true;
template <>
inline constexpr bool
    specialized_engine_v<secp256k1_engine_of<backend::secp256k1_capabilities::schnorr>> = true;
template <>
inline constexpr bool
    specialized_engine_v<secp256k1_engine_of<backend::secp256k1_capabilities::recoverable>> = true;
template <>
inline constexpr bool
    specialized_engine_v<secp256k1_engine_of<backend::secp256k1_capabilities::ecdh>> = true;
template <>
inline constexpr bool
    specialized_engine_v<secp256k1_engine_of<backend::secp256k1_capabilities::tweak>> = true;
template <>
inline constexpr bool
    specialized_engine_v<secp256k1_engine_of<backend::secp256k1_capabilities::ellswift>> = true;
template <>
inline constexpr bool
    specialized_engine_v<secp256k1_engine_of<backend::secp256k1_capabilities::musig>> = true;
template <>
inline constexpr bool
    specialized_engine_v<secp256k1_engine_of<backend::secp256k1_capabilities::silent_payments>> =
        true;

// The engines read the key engine's state and hold the point engine's types (the curve's one
// backend), so that one engine's object passes to another's.

/**
 * Whether the engines of `Capabilities` read the key engine's state.
 *
 * @tparam Capabilities Tags of `backend::secp256k1_capabilities`.
 */
template <class... Capabilities>
inline constexpr bool secp256k1_same_key_state =
    (std::is_same_v<typename secp256k1_engine_of<Capabilities>::key_state,
                    secp256k1_engine_of<backend::secp256k1_capabilities::key>::state> &&
     ...);
/**
 * Whether the engines of `Capabilities` hold the point engine's point type.
 *
 * @tparam Capabilities Tags of `backend::secp256k1_capabilities`.
 */
template <class... Capabilities>
inline constexpr bool secp256k1_same_point =
    (std::is_same_v<typename secp256k1_engine_of<Capabilities>::point,
                    secp256k1_engine_of<backend::secp256k1_capabilities::point>::point> &&
     ...);
/**
 * Whether the engines of `Capabilities` hold the point engine's x-only point type.
 *
 * @tparam Capabilities Tags of `backend::secp256k1_capabilities`.
 */
template <class... Capabilities>
inline constexpr bool secp256k1_same_xonly_point =
    (std::is_same_v<typename secp256k1_engine_of<Capabilities>::xonly_point,
                    secp256k1_engine_of<backend::secp256k1_capabilities::point>::xonly_point> &&
     ...);
static_assert(
    secp256k1_same_key_state<
        backend::secp256k1_capabilities::ecdsa, backend::secp256k1_capabilities::schnorr,
        backend::secp256k1_capabilities::recoverable, backend::secp256k1_capabilities::ecdh,
        backend::secp256k1_capabilities::tweak, backend::secp256k1_capabilities::ellswift,
        backend::secp256k1_capabilities::musig, backend::secp256k1_capabilities::silent_payments>);
static_assert(
    secp256k1_same_point<
        backend::secp256k1_capabilities::key, backend::secp256k1_capabilities::ecdsa,
        backend::secp256k1_capabilities::recoverable, backend::secp256k1_capabilities::ecdh,
        backend::secp256k1_capabilities::tweak, backend::secp256k1_capabilities::ellswift,
        backend::secp256k1_capabilities::musig, backend::secp256k1_capabilities::silent_payments>);
static_assert(
    secp256k1_same_xonly_point<
        backend::secp256k1_capabilities::key, backend::secp256k1_capabilities::schnorr,
        backend::secp256k1_capabilities::tweak, backend::secp256k1_capabilities::silent_payments>);

}  // namespace webcpp::crypto::detail

#endif  // WEBCPP_CRYPTO_HAS_SECP256K1
#endif  // WEBCPP_CRYPTO_BACKENDS_SECP256K1_HPP
