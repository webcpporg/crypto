// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

/**
 P-256, NIST's curve of FIPS 186-5 (secp256r1): a key pair made from its 32-byte scalar, which
 `secret()` gives back, or drawn from the system's generator, and a public key validated once,
 kept as SEC 1's uncompressed point and made from it or from the compressed point;
 ECDSA over SHA-256 with RFC 6979's nonce, `key.sign(crypto::signing_schemes::ecdsa_sha256, input)`
 and `crypto::verify(crypto::signing_schemes::ecdsa_sha256, policy, signature, input, public_key)`,
 the input a message, hashed inside, or `crypto::signing_schemes::prehashed{digest}`, the
 signature a `curves::p256::ecdsa_signature`: signing gives low S, verification under
 `crypto::verification_policies::low_s_only` accepts low S alone and under `any_s` both; low S as
 the members `is_low_s()` and `low_s()` of the signature; ECDH's `agree`, the shared point's raw x
 coordinate, as WebCrypto's `deriveBits` gives it. The keys' and the signature's formats (SPKI,
 PKCS#8, PEM, the signature's DER) are `<webcpp/crypto/curves/p256/formats.hpp>`'s.

 The family's default backend, BearSSL on every target, is included when the program links it;
 a program that uses the family without linking it stops where it calls it, with the Jamfile
 line that links it.

 @see "P-256", in the guide.
*/
#ifndef WEBCPP_CRYPTO_CURVES_P256_HPP
#define WEBCPP_CRYPTO_CURVES_P256_HPP

#include <webcpp/crypto/config.hpp>

#include <webcpp/crypto/detail/async_access.hpp>
#include <webcpp/crypto/detail/asynchronous.hpp>
#include <webcpp/crypto/detail/backend/p256.hpp>
#include <webcpp/crypto/detail/capabilities.hpp>
#include <webcpp/crypto/detail/curve_of.hpp>
#include <webcpp/crypto/detail/defaults.hpp>
#include <webcpp/crypto/detail/format_members.hpp>
#include <webcpp/crypto/detail/p_curves.hpp>
#include <webcpp/crypto/detail/secret_keys.hpp>
#include <webcpp/crypto/detail/signature.hpp>
#include <webcpp/crypto/error.hpp>
#include <webcpp/crypto/keypair.hpp>
#include <webcpp/crypto/random_device.hpp>  // lint-world: random_device draws generate()'s scalar
#include <webcpp/crypto/signing.hpp>
#include <webcpp/secure/secret.hpp>
#include <webcpp/secure/timing_guard.hpp>

#include <boost/system/result.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <type_traits>
#include <utility>

namespace webcpp::crypto::curves::p256 {

/** The size of a secret key, the scalar d, big-endian. */
inline constexpr std::size_t secret_key_size = 32;
/** The size of a coordinate, x or y, big-endian. */
inline constexpr std::size_t coordinate_size = 32;
/** The size of a public key, SEC 1's uncompressed point 04 || x || y. */
inline constexpr std::size_t public_key_size = 65;
/** The size of the digest ECDSA signs, SHA-256's. */
inline constexpr std::size_t digest_size = 32;
/** The size of a signature, r || s (IEEE P1363, WebCrypto's form). */
inline constexpr std::size_t signature_size = 64;

}  // namespace webcpp::crypto::curves::p256

namespace webcpp::crypto::detail {

/**
 * Whether a P-256 ECDSA signature passes the verification policy's check, made on the public
 * signature before any backend call: r and s in range, 0 < r, s < n, under both policies, and
 * under `low_s_only` s at most (n - 1) / 2 too (design D9).
 *
 * @tparam Policy `verification_policies::low_s_only_t` or `verification_policies::any_s_t`.
 * @param signature_bytes The signature's 64 bytes, r then s.
 * @return Whether the backend is to verify it; false is `invalid_signature`.
 */
template <class Policy>
[[nodiscard]] bool p256_policy_admits(
    std::span<std::uint8_t const, curves::p256::signature_size> signature_bytes) noexcept {
    if (!p_curve_signature_in_range<families::p256>(signature_bytes)) {
        return false;
    }
    if constexpr (std::is_same_v<Policy, verification_policies::low_s_only_t>) {
        return p_curve_low_s<families::p256>(
            signature_bytes.template last<curves::p256::coordinate_size>());
    } else {
        static_assert(std::is_same_v<Policy, verification_policies::any_s_t>,
                      "webcpp::crypto: P-256 verifies under "
                      "crypto::verification_policies::low_s_only or any_s.");
        return true;
    }
}

/** The tag of `curves::p256::ecdsa_signature`. */
struct p256_ecdsa_signature_tag {
    /** No recovery id. */
    static constexpr bool recoverable = false;
    /** ECDSA: `is_low_s()` and `low_s()`. */
    static constexpr bool ecdsa = true;

    /**
     * Whether a signature is in its low-S form: 0 < r < n and 0 < s <= (n - 1) / 2. Arithmetic on
     * public bytes, with no backend; the one predicate `low_s_only` applies as well.
     *
     * @param signature_bytes The signature's 64 bytes, r then s.
     * @return Whether it is low S.
     */
    [[nodiscard]] static bool is_low_s(
        std::span<std::uint8_t const, curves::p256::signature_size> signature_bytes) noexcept {
        return p256_policy_admits<verification_policies::low_s_only_t>(signature_bytes);
    }

    /**
     * The low-S form of a signature: s replaced by n - s when it is above (n - 1) / 2. Arithmetic
     * on public bytes, with no backend.
     *
     * @param signature_bytes The signature's 64 bytes, r then s.
     * @return The bytes with s at most (n - 1) / 2; `invalid_signature` when r or s is 0 or not
     * below n.
     */
    [[nodiscard]] static boost::system::result<
        std::array<std::uint8_t, curves::p256::signature_size>>
    low_s(std::span<std::uint8_t const, curves::p256::signature_size> signature_bytes) noexcept {
        if (!p_curve_signature_in_range<families::p256>(signature_bytes)) {
            return error::invalid_signature;
        }
        std::array<std::uint8_t, curves::p256::signature_size> low_bytes{};
        std::ranges::copy(signature_bytes, low_bytes.begin());
        auto const s_value = signature_bytes.last<curves::p256::coordinate_size>();
        if (!p_curve_low_s<families::p256>(s_value)) {
            p_curve_negate_scalar<families::p256>(
                s_value, std::span(low_bytes).last<curves::p256::coordinate_size>());
        }
        return low_bytes;
    }
};

/**
 * Whether the P-256 engine `Engine` signs a message, or with `Prehashed` a digest given as
 * `crypto::signing_schemes::prehashed` (design D9): a digest on the digest form,
 * `backend::p256_ecdsa_signing`; a message on the message form,
 * `backend::p256_ecdsa_message_signing`, or else on the digest form after SHA-256, so that `sign`
 * agrees with `supports_v`, which counts either form. True for the family's primary engine, whose
 * generated refusal speaks, and for a test's unmarked stand-in, taken at its word; for an engine a
 * backend's header specialises (`specialized_engine_v`), the form asserted by a message that names
 * it. A function template per engine and kind of input, so that a refusal is said once.
 *
 * @tparam Engine The P-256 engine of the key pair's backend.
 * @tparam Prehashed Whether the input is the marker of a digest.
 * @return Whether the key pair may call the engine.
 */
template <class Engine, bool Prehashed>
constexpr bool p256_signing_checked() noexcept {
    if constexpr (!specialized_engine_v<Engine> ||
                  (!Prehashed && backend::p256_ecdsa_message_signing<Engine>)) {
        return true;
    } else {
        if constexpr (Prehashed) {
            static_assert(
                backend::p256_ecdsa_signing<Engine>,
                "webcpp::crypto: this backend has P-256 but not "
                "crypto::capabilities::p256_ecdsa_signing: sign of "
                "crypto::signing_schemes::prehashed is not available on it; sign the message.");
        } else {
            static_assert(backend::p256_ecdsa_signing<Engine>,
                          "webcpp::crypto: this backend has P-256 but neither "
                          "crypto::capabilities::p256_ecdsa_message_signing nor "
                          "crypto::capabilities::p256_ecdsa_signing: sign of a message is not "
                          "available on it.");
        }
        return backend::p256_ecdsa_signing<Engine>;
    }
}

/**
 * Whether the P-256 engine `Engine` verifies a message, or with `Prehashed` a digest given as
 * `crypto::signing_schemes::prehashed`, as `p256_signing_checked` asks the signing forms: a digest
 * on `backend::p256_ecdsa_verifying`; a message on `backend::p256_ecdsa_message_verifying`, or else
 * on the digest form after SHA-256.
 *
 * @tparam Engine The P-256 engine of the key's backend.
 * @tparam Prehashed Whether the input is the marker of a digest.
 * @return Whether the key may call the engine.
 */
template <class Engine, bool Prehashed>
constexpr bool p256_verifying_checked() noexcept {
    if constexpr (!specialized_engine_v<Engine> ||
                  (!Prehashed && backend::p256_ecdsa_message_verifying<Engine>)) {
        return true;
    } else {
        if constexpr (Prehashed) {
            static_assert(
                backend::p256_ecdsa_verifying<Engine>,
                "webcpp::crypto: this backend has P-256 but not "
                "crypto::capabilities::p256_ecdsa_verifying: verify of "
                "crypto::signing_schemes::prehashed is not available on it; verify the message.");
        } else {
            static_assert(backend::p256_ecdsa_verifying<Engine>,
                          "webcpp::crypto: this backend has P-256 but neither "
                          "crypto::capabilities::p256_ecdsa_message_verifying nor "
                          "crypto::capabilities::p256_ecdsa_verifying: verify of a message is not "
                          "available on it.");
        }
        return backend::p256_ecdsa_verifying<Engine>;
    }
}

/**
 * Verifies an ECDSA signature over SHA-256 with a P-256 point on `Backend` under `Policy`: the
 * work of `basic_public_key::verify` and of `crypto::verify` of `ecdsa_sha256`, which hold the
 * guard and have checked the policy. A message goes to the engine's message form when it has one,
 * else it is hashed here for the digest form; a digest goes to the digest form.
 *
 * @tparam Backend The key's backend.
 * @tparam Policy `verification_policies::low_s_only_t` or `verification_policies::any_s_t`.
 * @tparam Input A message or `crypto::signing_schemes::prehashed<32>`; anything else stops the
 * build.
 * @param signature_bytes The signature's 64 bytes, r then s.
 * @param signing_input The signed message, or the marker of its digest.
 * @param point_bytes The public key's point, validated when the key was made.
 * @return Nothing; `invalid_signature` for a signature out of range, a high S under `low_s_only`,
 * both refused before the backend, and a signature that does not verify; the message form's other
 * error when its backend fails.
 */
template <class Backend, class Policy, class Input>
[[nodiscard]] boost::system::result<void> p256_verify(
    std::span<std::uint8_t const, curves::p256::signature_size> signature_bytes,
    Input const& signing_input,
    std::span<std::uint8_t const, curves::p256::public_key_size> point_bytes) noexcept {
    check_input<signing_schemes::ecdsa_sha256_t, Input, Backend>();
    using engine = p_curve_engine<families::p256, Backend>;
    constexpr bool prehashed = is_prehashed_v<Input>;
    // Nested tests, so that an input check_input refused never names p256_verifying_checked, whose
    // assertion would be a second error (review 7 m1): a && in one condition instantiates both;
    // nested rather than chained, whose two refusals would be clones of one branch.
    if constexpr (input_valid_v<signing_schemes::ecdsa_sha256_t, Input, Backend>) {
        if constexpr (p256_verifying_checked<engine, prehashed>()) {
            if (!p256_policy_admits<Policy>(signature_bytes)) {
                return error::invalid_signature;
            }
            if constexpr (!prehashed && backend::p256_ecdsa_message_verifying<engine>) {
                return engine::verify_message(point_bytes, message_bytes(signing_input),
                                              signature_bytes);
            } else {
                std::array<std::uint8_t, curves::p256::digest_size> digest_bytes{};
                if constexpr (prehashed) {
                    std::ranges::copy(signing_input.digest, digest_bytes.begin());
                } else {
                    digest_bytes = sha256_of(message_bytes(signing_input));
                }
                if (!engine::verify(point_bytes, digest_bytes, signature_bytes)) {
                    return error::invalid_signature;
                }
                return {};
            }
        } else {
            // Never compiled into a program: an assertion of p256_verifying_checked stopped the
            // build.
            return error::invalid_signature;
        }
    } else {
        // Never compiled into a program: check_input stopped the build.
        return error::invalid_signature;
    }
}

}  // namespace webcpp::crypto::detail

namespace webcpp::crypto::curves::p256 {

/**
 * A P-256 ECDSA signature, 64 bytes, r then s: what `sign` gives under
 * `crypto::signing_schemes::ecdsa_sha256` and `crypto::verify` of that scheme takes.
 *
 * Each of r and s is 32 bytes big-endian (IEEE P1363, WebCrypto's form). `from_bytes` checks the
 * size alone; whether r and s are in range, and s low, is verification's and `low_s()`'s
 * judgment.
 */
using ecdsa_signature = detail::basic_signature<detail::p256_ecdsa_signature_tag, signature_size>;

/**
 * A P-256 public key, validated: a point on the curve, its coordinates below p, never the
 * identity, kept as SEC 1's uncompressed point.
 *
 * It holds nothing secret and is copied freely; it is made only by the functions that return
 * one, so that it is always valid: a peer's key is made once, where it arrives, and kept.
 *
 * @tparam Backend The backend that checks the point; by default the family's
 * (`default_backend_t<families::p256>`).
 */
template <class Backend = default_backend_t<families::p256>>
class basic_public_key {
    using engine = detail::p_curve_engine<families::p256, Backend>;

    friend struct detail::p_curve_access;

public:
    /** The family, for `supports_v`. */
    using family_type = families::p256;
    /** The algorithm, for `supports_v`. */
    using name_type = families::p256;
    /** The backend. */
    using backend_type = Backend;
    /** The size of the encoded point, uncompressed. */
    static constexpr std::size_t public_key_size = p256::public_key_size;
    /** The size of a coordinate. */
    static constexpr std::size_t coordinate_size = p256::coordinate_size;

    /**
     * Makes a public key from SEC 1's uncompressed point, as WebCrypto's `exportKey("raw")`
     * writes it, or from its compressed point, on every backend.
     *
     * A compressed point's y is computed by the backend, a square root modulo p on public data
     * (BearSSL's internal big integers, since BearSSL decodes uncompressed points alone), and the
     * point is then checked as an uncompressed one is.
     *
     * @param encoded_point 65 bytes, 04, x, y; or 33 bytes, 02 or 03 by y's parity, then x.
     * @return The public key; `invalid_public_key` for another size, a first byte that is not its
     * size's (the hybrid forms 06 and 07 included), a coordinate not below p, an x that is no
     * point's, or a point off the curve.
     */
    [[nodiscard]] static boost::system::result<basic_public_key> from_bytes(
        std::span<std::uint8_t const> encoded_point) noexcept {
        secure::timing_guard const timing_scope;
        if constexpr (detail::specialized_engine_v<engine>) {
            static_assert(
                detail::backend::p256_point<engine>,
                "webcpp::crypto: this backend has P-256 but not crypto::capabilities::p256_point: "
                "a public key's point cannot be checked, and from_bytes is not available on it.");
        }
        if constexpr (!detail::capability_usable_v<engine, detail::backend::p256_point<engine>>) {
            // Never compiled into a program: the assertion above stopped the build.
            return error::invalid_public_key;
        } else {
            if (encoded_point.size() == 1 + coordinate_size) {
                if (encoded_point[0] != 0x02 && encoded_point[0] != 0x03) {
                    return error::invalid_public_key;
                }
                std::array<std::uint8_t, public_key_size> point_bytes{0x04};
                auto const x_coordinate =
                    encoded_point.subspan(1).template first<coordinate_size>();
                std::ranges::copy(x_coordinate, point_bytes.begin() + 1);
                if (!engine::decompress(encoded_point[0], x_coordinate,
                                        std::span(point_bytes).template last<coordinate_size>())) {
                    return error::invalid_public_key;
                }
                return checked(point_bytes);
            }
            if (encoded_point.size() != public_key_size || encoded_point[0] != 0x04) {
                return error::invalid_public_key;
            }
            return checked(encoded_point.template first<public_key_size>());
        }
    }

    /**
     * Makes a public key from its two coordinates, as a JSON Web Key's `x` and `y` carry them.
     *
     * @param x_coordinate 32 bytes, big-endian.
     * @param y_coordinate 32 bytes, big-endian.
     * @return The public key; `invalid_public_key` for a coordinate not below p or a point off
     * the curve.
     */
    [[nodiscard]] static boost::system::result<basic_public_key> from_coordinates(
        std::span<std::uint8_t const, coordinate_size> x_coordinate,
        std::span<std::uint8_t const, coordinate_size> y_coordinate) noexcept {
        secure::timing_guard const timing_scope;
        std::array<std::uint8_t, public_key_size> point_bytes{0x04};
        std::ranges::copy(x_coordinate, point_bytes.begin() + 1);
        std::ranges::copy(y_coordinate, point_bytes.begin() + 1 + coordinate_size);
        return checked(point_bytes);
    }

    /**
     * The point, as WebCrypto's `exportKey("raw")` writes it.
     *
     * @return 65 bytes: 04, x, y.
     */
    [[nodiscard]] std::array<std::uint8_t, public_key_size> uncompressed() const noexcept {
        return point_;
    }

    /**
     * The compressed point, as OpenSSL's `POINT_CONVERSION_COMPRESSED` writes it: copied from the
     * point the key holds, with no backend call.
     *
     * @return 33 bytes: 02 when y is even, 03 when it is odd, then x.
     */
    [[nodiscard]] std::array<std::uint8_t, 1 + coordinate_size> compressed() const noexcept {
        std::array<std::uint8_t, 1 + coordinate_size> compressed_point{};
        compressed_point[0] = static_cast<std::uint8_t>(0x02U | (point_.back() & 1U));
        std::ranges::copy(std::span<std::uint8_t const>(point_).subspan(1, coordinate_size),
                          compressed_point.begin() + 1);
        return compressed_point;
    }

    /**
     * Encodes the key in `format`, as `codecs::encode(format, key)` does.
     *
     * The formats are `formats::raw`, the uncompressed point, 65 bytes (`raw(formats::compressed)`
     * 33), `formats::spki`, RFC 5480's 91 bytes (`spki(formats::compressed)` 59), and
     * `formats::pem(formats::spki)`, their PEM. Defined by
     * `<webcpp/crypto/curves/p256/formats.hpp>`: without it, the call is the compiler's "deduced
     * return type used before it is defined".
     *
     * @tparam Format The format's type.
     * @param format The format.
     * @return What `codecs::encode(format, key)` returns.
     */
    template <class Format>
    [[nodiscard]] auto encode(Format const& format) const
        noexcept(detail::encode_is_noexcept<Format, basic_public_key>());

    /**
     * Decodes a public key from `input` in `format`, as `codecs::decode<basic_public_key>` does.
     *
     * Defined by `<webcpp/crypto/curves/p256/formats.hpp>`, as `encode` is.
     *
     * @tparam Format The format's type.
     * @tparam Input The input's type: bytes, or a text for a PEM.
     * @param format The format.
     * @param input The encoding.
     * @return What `codecs::decode<basic_public_key>(format, input)` returns.
     */
    template <class Format, class Input>
    [[nodiscard]] static auto decode(Format const& format, Input const& input) noexcept(
        detail::decode_is_noexcept<basic_public_key, Format, Input>());

    /**
     * Verifies an ECDSA signature over SHA-256 with this key under a verification policy:
     * `crypto::verify(crypto::signing_schemes::ecdsa_sha256, verification_policy, signature_value,
     * signing_input, key)`, of which it is the member form, with the same work, results and
     * refusals.
     *
     * Under `crypto::verification_policies::low_s_only` a high S is refused before any backend
     * call, as a signature crypto made is checked; under `any_s` a high S and a low S are both
     * accepted, as FIPS 186-5 and WebCrypto accept them, for a signature a browser or a passkey
     * made.
     *
     * @tparam Scheme `crypto::signing_schemes::ecdsa_sha256_t`; another scheme stops the build.
     * @tparam Policy `crypto::verification_policies::low_s_only_t` or `any_s_t`; anything else
     * stops the build.
     * @tparam Signature `curves::p256::ecdsa_signature`; another type, bytes included, stops the
     * build.
     * @tparam Input A message, bytes that convert to `std::span<std::uint8_t const>`, of any size,
     * empty included, or `crypto::signing_schemes::prehashed<32>`; anything else stops the build.
     * @param signing_scheme `crypto::signing_schemes::ecdsa_sha256`.
     * @param verification_policy `crypto::verification_policies::low_s_only` or `any_s`.
     * @param signature_value The signature, r then s (IEEE P1363, WebCrypto's form); bytes from a
     * peer are made into one by `curves::p256::ecdsa_signature::from_bytes`.
     * @param signing_input The signed message, hashed with SHA-256 inside the call; or
     * `crypto::signing_schemes::prehashed{digest}`, its 32-byte SHA-256 digest.
     * @return Nothing; `invalid_signature` for an r or an s that is 0 or not below n, a high S
     * under `low_s_only`, and a signature that does not verify.
     */
    template <class Scheme, class Policy, class Signature, class Input>
    [[nodiscard]] boost::system::result<void> verify([[maybe_unused]] Scheme signing_scheme,
                                                     [[maybe_unused]] Policy verification_policy,
                                                     Signature const& signature_value,
                                                     Input const& signing_input) const noexcept {
        secure::timing_guard const timing_scope;
        static_assert(
            std::is_same_v<Scheme, signing_schemes::ecdsa_sha256_t>,
            "webcpp::crypto: a P-256 public key verifies crypto::signing_schemes::ecdsa_sha256.");
        static_assert(
            detail::waits_synchronously_v<Backend>,
            "webcpp::crypto: verify on this backend completes asynchronously: call async_verify.");
        if constexpr (std::is_same_v<Scheme, signing_schemes::ecdsa_sha256_t> &&
                      detail::waits_synchronously_v<Backend>) {
            if constexpr (detail::check_policy<Policy, signing_schemes::ecdsa_sha256_t,
                                               basic_public_key>()) {
                auto const wait_result = detail::synchronous_wait<Backend>::allowed();
                if (!wait_result) {
                    return wait_result.error();
                }
                return detail::p256_verify<Backend, Policy>(
                    detail::checked_signature_bytes<ecdsa_signature,
                                                    signing_schemes::ecdsa_sha256_t>(
                        signature_value),
                    signing_input, point_);
            } else {
                // Never compiled into a program: check_policy stopped the build.
                return error::invalid_signature;
            }
        } else {
            // Never compiled into a program: an assertion above stopped the build.
            return error::invalid_signature;
        }
    }

    /**
     * Stops the build: a `verify` of the arity before the verification policies,
     * `key.verify(scheme, signature, input)`, with no policy after the scheme; the message names
     * the policies `crypto::signing_schemes::ecdsa_sha256` takes on a P-256 key.
     *
     * @tparam Scheme A scheme tag.
     * @tparam Signature The signature's type, which is no policy.
     * @tparam Input The input's type.
     * @param signing_scheme The scheme.
     * @param signature_value The signature.
     * @param signing_input The message or the marker.
     * @return Never: the call does not compile.
     */
    template <class Scheme, class Signature, class Input>
        requires(detail::is_scheme_v<Scheme> && !detail::is_policy_v<Signature>)
    [[nodiscard]] boost::system::result<void> verify(
        [[maybe_unused]] Scheme signing_scheme, [[maybe_unused]] Signature const& signature_value,
        [[maybe_unused]] Input const& signing_input) const noexcept {
        detail::refuse_missing_policy<Scheme, basic_public_key>();
        return error::invalid_signature;
    }

    /**
     * Verifies an ECDSA signature over SHA-256 with this key under a verification policy,
     * asynchronously: `verify` run when the operation is initiated, its result posted to
     * `completion_executor`; the member form of the free `crypto::async_verify`, with the same
     * arguments and this key, which calls it.
     *
     * The key and the bytes the input views are the caller's until the completion; the signature
     * is copied. On a backend that completes by itself, crypto applies the policy before the engine
     * is called, as `verify` does: a high S under `low_s_only` completes with `invalid_signature`
     * and the engine is never called.
     *
     * Declared here and defined in `<webcpp/crypto/async.hpp>`, which a program includes to call
     * it, with `<library>/webcpp/asio//asio` in its Jamfile; without it, the call is the compiler's
     * "deduced return type used before it is defined".
     *
     * @tparam Executor The executor's type, an Asio executor (an `io_context`'s or a strand's).
     * @tparam Scheme `crypto::signing_schemes::ecdsa_sha256_t`; another scheme stops the build.
     * @tparam Policy `crypto::verification_policies::low_s_only_t` or `any_s_t`; anything else
     * stops the build.
     * @tparam Signature `curves::p256::ecdsa_signature`; another type, bytes included, stops the
     * build.
     * @tparam Input A message, bytes that convert to `std::span<std::uint8_t const>`, of any size,
     * empty included, or `crypto::signing_schemes::prehashed<32>`; anything else stops the build.
     * @tparam CompletionToken Any completion token for the signature `completion_token` states.
     * @param completion_executor The executor the completion is posted to.
     * @param signing_scheme `crypto::signing_schemes::ecdsa_sha256`.
     * @param verification_policy `crypto::verification_policies::low_s_only` or `any_s`.
     * @param signature_value The signature, r then s (IEEE P1363, WebCrypto's form).
     * @param signing_input The signed message, or `crypto::signing_schemes::prehashed{digest}`, its
     * 32-byte SHA-256 digest.
     * @param completion_token The completion token, of signature `void(boost::system::error_code)`:
     * `invalid_signature` for an r or an s that is 0 or not below n, a high S under `low_s_only`,
     * and one that does not verify.
     * @return What the completion token's `async_result` gives.
     */
    template <class Executor, class Scheme, class Policy, class Signature, class Input,
              class CompletionToken>
    auto async_verify(Executor const& completion_executor, Scheme signing_scheme,
                      Policy verification_policy, Signature const& signature_value,
                      Input const& signing_input, CompletionToken&& completion_token) const;

    /**
     * Stops the build: an `async_verify` of the arity before the verification policies,
     * `key.async_verify(executor, scheme, signature, input, token)`, with no policy after the
     * scheme; the message names the policies `crypto::signing_schemes::ecdsa_sha256` takes on a
     * P-256 key.
     *
     * @tparam Executor The executor's type.
     * @tparam Scheme A scheme tag.
     * @tparam Signature The signature's type, which is no policy.
     * @tparam Input The input's type.
     * @tparam CompletionToken The completion token's type.
     * @param completion_executor The executor.
     * @param signing_scheme The scheme.
     * @param signature_value The signature.
     * @param signing_input The message or the marker.
     * @param completion_token The completion token.
     */
    template <class Executor, class Scheme, class Signature, class Input, class CompletionToken>
        requires(detail::is_scheme_v<Scheme> && !detail::is_policy_v<Signature>)
    void async_verify([[maybe_unused]] Executor const& completion_executor,
                      [[maybe_unused]] Scheme signing_scheme,
                      [[maybe_unused]] Signature const& signature_value,
                      [[maybe_unused]] Input const& signing_input,
                      [[maybe_unused]] CompletionToken&& completion_token) const {
        detail::refuse_missing_policy<Scheme, basic_public_key>();
    }

    /**
     * Whether two keys are the same point.
     *
     * @param other_key The other key.
     * @return True for the same 65 bytes.
     */
    [[nodiscard]] bool operator==(basic_public_key const& other_key) const noexcept = default;

private:
    basic_public_key() noexcept = default;

    // The backend's check of a point whose size and first byte are checked, and the key made of
    // it: the work of `from_bytes` and `from_coordinates`, which hold their own guards.
    [[nodiscard]] static boost::system::result<basic_public_key> checked(
        std::span<std::uint8_t const, public_key_size> point_bytes) noexcept {
        if constexpr (detail::specialized_engine_v<engine>) {
            static_assert(detail::backend::p256_point<engine>,
                          "webcpp::crypto: this backend has P-256 but not "
                          "crypto::capabilities::p256_point: a public key's point cannot be "
                          "checked, and from_coordinates is not available on it.");
        }
        if constexpr (!detail::capability_usable_v<engine, detail::backend::p256_point<engine>>) {
            // Never compiled into a program: the assertion above stopped the build.
            return error::invalid_public_key;
        } else {
            if (!engine::valid_point(point_bytes)) {
                return error::invalid_public_key;
            }
            basic_public_key made_key;
            std::ranges::copy(point_bytes, made_key.point_.begin());
            return made_key;
        }
    }

    std::array<std::uint8_t, public_key_size> point_{};
};

/** The public key on the default backend. */
using public_key = basic_public_key<>;

/**
 * A P-256 key pair: its secret scalar d, kept by the backend and wiped by every move and by the
 * destructor, and its public point d * G, computed once when it is made.
 *
 * @tparam Backend The backend; by default the family's (`default_backend_t<families::p256>`).
 */
template <class Backend = default_backend_t<families::p256>>
class basic_keypair {
    using state_type = detail::p_curve_state<families::p256, Backend>;
    using engine = detail::p_curve_engine<families::p256, Backend>;
    using traits = detail::p_curve_traits<families::p256>;

    // The asynchronous family's error completions make the empty object a move leaves.
    friend struct detail::async_access;

public:
    /** The family, for `supports_v`. */
    using family_type = families::p256;
    /** The algorithm, for `supports_v`. */
    using name_type = families::p256;
    /** The backend. */
    using backend_type = Backend;
    /** The public key's type, which `crypto::verify` and `agree` take. */
    using public_key_type = basic_public_key<Backend>;
    /** The size of the secret scalar, which `from_secret` takes and `secret()` gives. */
    static constexpr std::size_t secret_key_size = p256::secret_key_size;
    /** The size of the public key, SEC 1's uncompressed point. */
    static constexpr std::size_t public_key_size = p256::public_key_size;

    /**
     * Makes a key pair from its secret scalar, as a program that kept `secret()` loads it again.
     *
     * @param secret_scalar 32 bytes, big-endian, not zero and below the group order n.
     * @return The key pair; `invalid_key_size`; `invalid_secret_key` for a scalar 0 or not below
     * n, refused before the backend; `backend_failure`.
     */
    [[nodiscard]] static boost::system::result<basic_keypair> from_secret(
        std::span<std::uint8_t const> secret_scalar) noexcept {
        secure::timing_guard const timing_scope;
        static_assert(detail::waits_synchronously_v<Backend>,
                      "webcpp::crypto: from_secret on this backend completes asynchronously: call "
                      "async_from_secret.");
        if constexpr (!detail::waits_synchronously_v<Backend>) {
            // Never compiled into a program: the assertion above stopped the build.
            return error::backend_failure;
        } else {
            // The trait first, then the capability (design D3's amendment, D9).
            static_assert(detail::secret_keys_enter_v<engine, Backend>,
                          "webcpp::crypto: this backend keeps its keys: no secret key enters it "
                          "(crypto::imports_secret_keys_v is false), so P-256's from_secret, which "
                          "needs crypto::capabilities::p256_import, is not available on it; make a "
                          "key with generate.");
            if constexpr (detail::specialized_engine_v<engine> &&
                          detail::secret_keys_enter_v<engine, Backend>) {
                static_assert(detail::backend::p256_import<engine>,
                              "webcpp::crypto: this backend has P-256 but not "
                              "crypto::capabilities::p256_import: from_secret is not available on "
                              "it; make a key with generate.");
            }
            if constexpr (!detail::secret_keys_enter_v<engine, Backend> ||
                          !detail::capability_usable_v<engine,
                                                       detail::backend::p256_import<engine>>) {
                // Never compiled into a program: an assertion above stopped the build.
                return error::backend_failure;
            } else {
                auto const wait_result = detail::synchronous_wait<Backend>::allowed();
                if (!wait_result) {
                    return wait_result.error();
                }
                if (secret_scalar.size() != secret_key_size) {
                    return error::invalid_key_size;
                }
                auto const scalar_bytes = secret_scalar.template first<secret_key_size>();
                if (!detail::p_curve_scalar_valid(scalar_bytes, traits::order)) {
                    return error::invalid_secret_key;
                }
                basic_keypair made_pair;
                auto const engine_keyed = engine::import_secret(made_pair.state_, scalar_bytes);
                if (!engine_keyed) {
                    return engine_keyed.error();
                }
                made_pair.keyed_ = true;
                return made_pair;
            }
        }
    }

    /**
     * Makes a key pair from a fresh scalar: the backend's own, on a backend that draws its keys
     * (design R3), else drawn from the system's generator until it is below the group order (a
     * draw is refused about once in 2^32) and imported.
     *
     * @return The key pair; `entropy_unavailable` when the system's generator fails or there is
     * none; `backend_failure`.
     */
    [[nodiscard]] static boost::system::result<basic_keypair> generate() noexcept {
        secure::timing_guard const timing_scope;
        static_assert(detail::waits_synchronously_v<Backend>,
                      "webcpp::crypto: generate on this backend completes asynchronously: call "
                      "async_generate.");
        if constexpr (!detail::waits_synchronously_v<Backend>) {
            // Never compiled into a program: the assertion above stopped the build.
            return error::backend_failure;
        } else {
            auto const wait_result = detail::synchronous_wait<Backend>::allowed();
            if (!wait_result) {
                return wait_result.error();
            }
            return generated();
        }
    }

    /**
     * Makes a key pair from its secret scalar, asynchronously: `from_secret` run when the operation
     * is initiated, its result posted to `completion_executor`; the member form of the free
     * `crypto::async_from_secret<basic_keypair>`, with the same arguments, which calls it.
     *
     * Declared here and defined in `<webcpp/crypto/async.hpp>`, which a program includes to call
     * it, with `<library>/webcpp/asio//asio` in its Jamfile; without it, the call is the compiler's
     * "deduced return type used before it is defined".
     *
     * @tparam Executor The executor's type, an Asio executor (an `io_context`'s or a strand's).
     * @tparam CompletionToken Any completion token for the signature `completion_token` states.
     * @param completion_executor The executor the completion is posted to.
     * @param secret_scalar 32 bytes, big-endian, the caller's until the completion.
     * @param completion_token The completion token, of signature
     * `void(boost::system::error_code, basic_keypair)`; on an error the key pair is empty, and
     * every member refuses with `invalid_state` (`invalid_key_size`, `invalid_secret_key`,
     * `backend_failure`).
     * @return What the completion token's `async_result` gives.
     */
    template <class Executor, class CompletionToken>
    static auto async_from_secret(Executor const& completion_executor,
                                  std::span<std::uint8_t const> secret_scalar,
                                  CompletionToken&& completion_token);

    /**
     * Makes a key pair from a fresh scalar, asynchronously: `generate` run when the operation is
     * initiated, its result posted to `completion_executor`; the member form of
     * `crypto::async_generate<basic_keypair>(completion_executor, completion_token)`, which calls
     * it.
     *
     * Declared here and defined in `<webcpp/crypto/async.hpp>`, which a program includes to call
     * it, with `<library>/webcpp/asio//asio` in its Jamfile; without it, the call is the compiler's
     * "deduced return type used before it is defined".
     *
     * @tparam Executor The executor's type, an Asio executor (an `io_context`'s or a strand's).
     * @tparam CompletionToken Any completion token for the signature `completion_token` states.
     * @param completion_executor The executor the completion is posted to.
     * @param completion_token The completion token, of signature
     * `void(boost::system::error_code, basic_keypair)`; on an error the key pair is empty
     * (`entropy_unavailable`, `backend_failure`).
     * @return What the completion token's `async_result` gives.
     */
    template <class Executor, class CompletionToken>
    static auto async_generate(Executor const& completion_executor,
                               CompletionToken&& completion_token);

    /**
     * Moves the key pair; the source is wiped and empty.
     *
     * @param moved_from The key pair moved from.
     */
    basic_keypair(basic_keypair&& moved_from) noexcept
        : keyed_(std::exchange(moved_from.keyed_, false)) {
        engine::move(state_, moved_from.state_);
    }

    /**
     * Moves over this key pair, which is wiped first.
     *
     * @param moved_from The key pair moved from, wiped and empty after.
     * @return This key pair.
     */
    basic_keypair& operator=(basic_keypair&& moved_from) noexcept {
        if (this != &moved_from) {
            engine::reset(state_);
            keyed_ = std::exchange(moved_from.keyed_, false);
            engine::move(state_, moved_from.state_);
        }
        return *this;
    }

    /** Not copyable: a secret key has one owner. */
    basic_keypair(basic_keypair const&) = delete;
    /** Not copyable: a secret key has one owner. */
    basic_keypair& operator=(basic_keypair const&) = delete;

    /** Wipes the secret scalar. */
    ~basic_keypair() { engine::reset(state_); }

    /**
     * The public key, computed when the key pair was made.
     *
     * @return The public key; `invalid_state` moved from; `backend_failure`.
     */
    [[nodiscard]] boost::system::result<basic_public_key<Backend>> public_key() const noexcept {
        if constexpr (detail::specialized_engine_v<engine>) {
            static_assert(
                detail::backend::p256_public<engine>,
                "webcpp::crypto: this backend has P-256 but not crypto::capabilities::p256_public: "
                "a key pair's public_key() is not available on it.");
        }
        if constexpr (!detail::capability_usable_v<engine, detail::backend::p256_public<engine>>) {
            // Never compiled into a program: the assertion above stopped the build.
            return error::backend_failure;
        } else {
            if (!keyed_) {
                return error::invalid_state;
            }
            auto made_key = detail::p_curve_access::blank<basic_public_key<Backend>>();
            auto const engine_done =
                engine::public_key(state_, detail::p_curve_access::point(made_key));
            if (!engine_done) {
                return engine_done.error();
            }
            return made_key;
        }
    }

    /**
     * The secret scalar, for a program that keeps the key pair and makes it again with
     * `from_secret`.
     *
     * @return 32 secret bytes, big-endian; `invalid_state` moved from; `backend_failure`.
     */
    [[nodiscard]] boost::system::result<secure::secret<secret_key_size>> secret() const noexcept {
        // The trait first, then the capability (design D3's amendment, D9).
        static_assert(detail::secret_keys_leave_v<engine, Backend>,
                      "webcpp::crypto: this backend keeps its keys: no secret key leaves it "
                      "(crypto::exports_secret_keys_v is false), so P-256's secret(), which needs "
                      "crypto::capabilities::p256_export, is not available on it.");
        if constexpr (detail::specialized_engine_v<engine> &&
                      detail::secret_keys_leave_v<engine, Backend>) {
            static_assert(detail::backend::p256_export<engine>,
                          "webcpp::crypto: this backend has P-256 but not "
                          "crypto::capabilities::p256_export: secret() is not available on it.");
        }
        if constexpr (!detail::secret_keys_leave_v<engine, Backend> ||
                      !detail::capability_usable_v<engine, detail::backend::p256_export<engine>>) {
            // Never compiled into a program: an assertion above stopped the build.
            return error::backend_failure;
        } else {
            if (!keyed_) {
                return error::invalid_state;
            }
            secure::secret<secret_key_size> scalar_bytes;
            auto const engine_done = engine::export_secret(state_, scalar_bytes.writable());
            if (!engine_done) {
                return engine_done.error();
            }
            return scalar_bytes;
        }
    }

    /**
     * Signs with ECDSA over SHA-256 and RFC 6979's deterministic nonce (no random number is
     * drawn: the same key and input give the same signature), S always low, at most (n - 1) / 2,
     * as libsecp256k1 signs: the signature is normalized after it is made.
     *
     * @tparam Scheme `crypto::signing_schemes::ecdsa_sha256_t`; another scheme stops the build.
     * @tparam Input A message, bytes that convert to `std::span<std::uint8_t const>`, of any size,
     * empty included, or `crypto::signing_schemes::prehashed<32>`; anything else stops the build.
     * @param signing_scheme `crypto::signing_schemes::ecdsa_sha256`.
     * @param signing_input The message, hashed with SHA-256 inside the call, as WebCrypto's ECDSA
     * with SHA-256 hashes it; or `crypto::signing_schemes::prehashed{digest}`, its 32-byte SHA-256
     * digest, signed as given.
     * @return The signature, `curves::p256::ecdsa_signature`, r then s (IEEE P1363, WebCrypto's
     * form); `invalid_state` moved from; `backend_failure`, which a valid key pair cannot cause.
     */
    template <class Scheme, class Input>
    [[nodiscard]] boost::system::result<detail::signature_of_t<basic_keypair, Scheme>> sign(
        [[maybe_unused]] Scheme signing_scheme, Input const& signing_input) const noexcept {
        secure::timing_guard const timing_scope;
        static_assert(
            std::is_same_v<Scheme, signing_schemes::ecdsa_sha256_t>,
            "webcpp::crypto: a P-256 key signs with crypto::signing_schemes::ecdsa_sha256.");
        static_assert(
            detail::waits_synchronously_v<Backend>,
            "webcpp::crypto: sign on this backend completes asynchronously: call async_sign.");
        if constexpr (std::is_same_v<Scheme, signing_schemes::ecdsa_sha256_t> &&
                      detail::waits_synchronously_v<Backend>) {
            detail::check_input<Scheme, Input, Backend>();
            if constexpr (detail::input_valid_v<Scheme, Input, Backend>) {
                auto const wait_result = detail::synchronous_wait<Backend>::allowed();
                if (!wait_result) {
                    return wait_result.error();
                }
                if constexpr (detail::is_prehashed_v<Input>) {
                    return signed_digest(signing_input.digest);
                } else {
                    return signed_message(detail::message_bytes(signing_input));
                }
            } else {
                // Never compiled into a program: check_input stopped the build.
                return error::backend_failure;
            }
        } else {
            // Never compiled into a program: an assertion above stopped the build.
            return error::backend_failure;
        }
    }

    /**
     * Signs with ECDSA over SHA-256, asynchronously: `sign` run when the operation is initiated,
     * its result posted to `completion_executor`; the member form of the free `crypto::async_sign`,
     * with the same arguments and this key pair, which calls it.
     *
     * The scheme and the input are checked as `crypto::can_sign` checks them, before anything
     * else. The key pair and the bytes the input views are the caller's until the completion.
     *
     * Declared here and defined in `<webcpp/crypto/async.hpp>`, which a program includes to call
     * it, with `<library>/webcpp/asio//asio` in its Jamfile; without it, the call is the compiler's
     * "deduced return type used before it is defined".
     *
     * @tparam Executor The executor's type, an Asio executor (an `io_context`'s or a strand's).
     * @tparam Scheme `crypto::signing_schemes::ecdsa_sha256_t`; another scheme stops the build.
     * @tparam Input A message, bytes that convert to `std::span<std::uint8_t const>`, of any size,
     * empty included, or `crypto::signing_schemes::prehashed<32>`; anything else stops the build.
     * @tparam CompletionToken Any completion token for the signature `completion_token` states.
     * @param completion_executor The executor the completion is posted to.
     * @param signing_scheme `crypto::signing_schemes::ecdsa_sha256`.
     * @param signing_input The message, hashed with SHA-256, or
     * `crypto::signing_schemes::prehashed{digest}`.
     * @param completion_token The completion token, of signature
     * `void(boost::system::error_code, curves::p256::ecdsa_signature)`: r then s, S low; on an
     * error the signature of zeros (`invalid_state`, `backend_failure`).
     * @return What the completion token's `async_result` gives.
     */
    template <class Executor, class Scheme, class Input, class CompletionToken>
    auto async_sign(Executor const& completion_executor, Scheme signing_scheme,
                    Input const& signing_input, CompletionToken&& completion_token) const;

    /**
     * ECDH with a peer's public key: the x coordinate of the shared point d * Q, raw, as
     * WebCrypto's `deriveBits` with ECDH on P-256 gives its 256 bits.
     *
     * The x coordinate is not a key: its bits are not uniform. A protocol hashes it into its keys,
     * with HKDF for instance; the derivation, its salt and its info are the protocol's.
     *
     * @param peer_key The peer's public key, validated when it was made.
     * @return 32 secret bytes, big-endian; `invalid_state` moved from; `backend_failure`, which a
     * valid key pair and a valid public key cannot cause.
     */
    [[nodiscard]] boost::system::result<secure::secret<coordinate_size>> agree(
        basic_public_key<Backend> const& peer_key) const noexcept {
        secure::timing_guard const timing_scope;
        static_assert(
            detail::waits_synchronously_v<Backend>,
            "webcpp::crypto: agree on this backend completes asynchronously: call async_agree.");
        if constexpr (!detail::waits_synchronously_v<Backend>) {
            // Never compiled into a program: the assertion above stopped the build.
            return error::backend_failure;
        } else {
            auto const wait_result = detail::synchronous_wait<Backend>::allowed();
            if (!wait_result) {
                return wait_result.error();
            }
            return agreed(peer_key);
        }
    }

    /**
     * ECDH with a peer's public key, asynchronously: `agree` run when the operation is initiated,
     * its result posted to `completion_executor`; the member form of
     * `crypto::async_agree(completion_executor, key_pair, peer_key, completion_token)`, which calls
     * it.
     *
     * The key pair and the peer's key are the caller's until the completion.
     *
     * Declared here and defined in `<webcpp/crypto/async.hpp>`, which a program includes to call
     * it, with `<library>/webcpp/asio//asio` in its Jamfile; without it, the call is the compiler's
     * "deduced return type used before it is defined".
     *
     * @tparam Executor The executor's type, an Asio executor (an `io_context`'s or a strand's).
     * @tparam CompletionToken Any completion token for the signature `completion_token` states.
     * @param completion_executor The executor the completion is posted to.
     * @param peer_key The peer's public key, validated when it was made.
     * @param completion_token The completion token, of signature
     * `void(boost::system::error_code, secure::secret<32>)`: the shared x, big-endian; on an error
     * a secret of zeros (`invalid_state`, `backend_failure`).
     * @return What the completion token's `async_result` gives.
     */
    template <class Executor, class CompletionToken>
    auto async_agree(Executor const& completion_executor, basic_public_key<Backend> const& peer_key,
                     CompletionToken&& completion_token) const;

    /**
     * Encodes the key pair in `format`, as `codecs::encode(format, key_pair)` does.
     *
     * The formats are `formats::raw`, its secret scalar (`secret()` under the format's name),
     * `formats::pkcs8`, RFC 5208's 138 bytes around RFC 5915's ECPrivateKey, and
     * `formats::pem(formats::pkcs8)`, their PEM; each result is secret. Defined by
     * `<webcpp/crypto/curves/p256/formats.hpp>`: without it, the call is the compiler's "deduced
     * return type used before it is defined".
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
     * Defined by `<webcpp/crypto/curves/p256/formats.hpp>`, as `encode` is.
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

private:
    basic_keypair() noexcept = default;

    // The work of generate, which holds the guard, and of a backend's asynchronous generation
    // (detail::async_access): the backend's own key when its engine draws one (design R3), else a
    // scalar from the system's generator, imported.
    [[nodiscard]] static boost::system::result<basic_keypair> generated() noexcept {
        if constexpr (detail::backend::p256_generate<engine>) {
            basic_keypair made_pair;
            auto const engine_drawn = engine::generate(made_pair.state_);
            if (!engine_drawn) {
                return engine_drawn.error();
            }
            made_pair.keyed_ = true;
            return made_pair;
        } else {
            // A backend that neither draws its keys nor imports them has no way to make one.
            static_assert(
                detail::secret_keys_enter_v<engine, Backend> &&
                    (!detail::specialized_engine_v<engine> || detail::backend::p256_import<engine>),
                "webcpp::crypto: this backend has P-256 but neither "
                "crypto::capabilities::p256_generate nor crypto::capabilities::p256_import: "
                "generate has no way to make a key on it.");
            // A runtime without the backend's algorithms refuses before the draw (the browser's
            // without WebCrypto: not_supported, not the generator's failure).
            auto const drawable = detail::synchronous_wait<Backend>::drawable();
            if (!drawable) {
                return drawable.error();
            }
            secure::secret<secret_key_size> scalar_bytes;
            auto const drawn = drawn_scalar(scalar_bytes);
            if (!drawn) {
                return drawn.error();
            }
            if constexpr (!detail::secret_keys_enter_v<engine, Backend> ||
                          !detail::capability_usable_v<engine,
                                                       detail::backend::p256_import<engine>>) {
                // Never compiled into a program: the assertion above stopped the build.
                return error::backend_failure;
            } else {
                return from_secret(scalar_bytes.bytes());
            }
        }
    }

    // A fresh scalar from the system's generator, drawn until it is below the group order (a draw
    // is refused about once in 2^32): the work of generate, and of a backend's asynchronous
    // generation that imports it (detail::async_access).
    [[nodiscard]] static boost::system::result<void> drawn_scalar(
        secure::secret<secret_key_size>& scalar_bytes) noexcept {
        random_device random_source;  // lint-world: the scalar
        do {
            if (!random_source.fill(scalar_bytes.writable())) {
                // The generator's not_supported (an Emscripten audio worklet) is the same failure
                // for a key pair: one error to handle.
                return error::entropy_unavailable;
            }
        } while (!detail::p_curve_scalar_valid(scalar_bytes.bytes(), traits::order));
        return {};
    }

    // The work of agree, which holds the guard, and of a backend's asynchronous agreement.
    [[nodiscard]] boost::system::result<secure::secret<coordinate_size>> agreed(
        basic_public_key<Backend> const& peer_key) const noexcept {
        if constexpr (detail::specialized_engine_v<engine>) {
            static_assert(detail::backend::p256_ecdh<engine>,
                          "webcpp::crypto: this backend has P-256 but not "
                          "crypto::capabilities::p256_ecdh: agree is not available on it.");
        }
        if constexpr (!detail::capability_usable_v<engine, detail::backend::p256_ecdh<engine>>) {
            // Never compiled into a program: the assertion above stopped the build.
            return error::backend_failure;
        } else {
            if (!keyed_) {
                return error::invalid_state;
            }
            secure::secret<coordinate_size> shared_bytes;
            auto const derive_result = engine::ecdh_x(
                state_, detail::p_curve_access::point(peer_key), shared_bytes.writable());
            if (!derive_result) {
                return derive_result.error();
            }
            return shared_bytes;
        }
    }

    // The work of sign, which holds the guard, for a message: the engine's message form when it
    // has one, else the message's SHA-256 signed on the digest form.
    [[nodiscard]] boost::system::result<ecdsa_signature> signed_message(
        std::span<std::uint8_t const> message_bytes) const noexcept {
        if constexpr (!detail::p256_signing_checked<engine, false>()) {
            // Never compiled into a program: the assertion of p256_signing_checked stopped the
            // build.
            return error::backend_failure;
        } else if constexpr (detail::backend::p256_ecdsa_message_signing<engine>) {
            if (!keyed_) {
                return error::invalid_state;
            }
            std::array<std::uint8_t, signature_size> signature_bytes{};
            auto const sign_result = engine::sign_message(state_, message_bytes, signature_bytes);
            if (!sign_result) {
                return sign_result.error();
            }
            return low_s_signature(signature_bytes);
        } else {
            return signed_digest(detail::sha256_of(message_bytes));
        }
    }

    // The work of sign, which holds the guard, for a digest: RFC 6979's signature of it on the
    // digest form.
    [[nodiscard]] boost::system::result<ecdsa_signature> signed_digest(
        std::span<std::uint8_t const, digest_size> digest_bytes) const noexcept {
        if constexpr (!detail::p256_signing_checked<engine, true>()) {
            // Never compiled into a program: the assertion of p256_signing_checked stopped the
            // build.
            return error::backend_failure;
        } else {
            if (!keyed_) {
                return error::invalid_state;
            }
            std::array<std::uint8_t, signature_size> signature_bytes{};
            auto const sign_result = engine::sign(state_, digest_bytes, signature_bytes);
            if (!sign_result) {
                return sign_result.error();
            }
            return low_s_signature(signature_bytes);
        }
    }

    // The engine's signature made low S in constant time: n - s is computed always and selected
    // with a mask, with no branch on s and nothing declassified, so that the signature stays as
    // secret to a constant-time checker as the engine made it.
    [[nodiscard]] static ecdsa_signature low_s_signature(
        std::array<std::uint8_t, signature_size>& signature_bytes) noexcept {
        auto const s_value = std::span<std::uint8_t const, signature_size>(signature_bytes)
                                 .template last<coordinate_size>();
        std::array<std::uint8_t, coordinate_size> negated_s{};
        detail::p_curve_negate_scalar<families::p256>(s_value, negated_s);
        unsigned const high_mask = detail::p_curve_high_s_mask<families::p256>(s_value);
        for (std::size_t byte_index = 0; byte_index < coordinate_size; ++byte_index) {
            auto& s_byte = signature_bytes[coordinate_size + byte_index];
            unsigned const kept_byte = s_byte;
            s_byte = static_cast<std::uint8_t>(
                kept_byte ^ (high_mask & (kept_byte ^ unsigned{negated_s[byte_index]})));
        }
        return detail::signature_access::of<ecdsa_signature>(signature_bytes);
    }

    state_type state_{};
    bool keyed_ = false;
};

/** The key pair on the default backend. */
using keypair = basic_keypair<>;

}  // namespace webcpp::crypto::curves::p256

namespace webcpp::crypto {

/**
 * Verifies an ECDSA signature over SHA-256 with a P-256 public key under a verification policy.
 *
 * The key's own `verify` is its member form, with the same work. Under
 * `crypto::verification_policies::low_s_only` a high S is refused before any backend call: the
 * policy of a signature crypto made, whose S is low. Under `any_s` a high S and a low S are both
 * accepted, as FIPS 186-5 and WebCrypto accept them: the policy of a signature a browser's
 * WebCrypto or a passkey made, whose S may be high.
 *
 * @tparam Backend The key's backend, which verifies: deduced from the key, or named first, as on
 * every curve, when it is the key's (another backend matches no overload).
 * @tparam Policy `crypto::verification_policies::low_s_only_t` or `any_s_t`; anything else stops
 * the build.
 * @tparam Signature `curves::p256::ecdsa_signature`; another type, a signature of another curve
 * or bytes, stops the build.
 * @tparam Input A message, bytes that convert to `std::span<std::uint8_t const>`, of any size,
 * empty included, or `crypto::signing_schemes::prehashed<32>`; anything else stops the build.
 * @param signing_scheme `crypto::signing_schemes::ecdsa_sha256`.
 * @param verification_policy `crypto::verification_policies::low_s_only` or `any_s`.
 * @param signature_value The signature, r then s (IEEE P1363, WebCrypto's form); bytes from a
 * peer are made into one by `curves::p256::ecdsa_signature::from_bytes`, and DER by
 * `codecs::decode<curves::p256::ecdsa_signature>(crypto::formats::der, bytes)`.
 * @param signing_input The signed message, hashed with SHA-256 inside the call; or
 * `crypto::signing_schemes::prehashed{digest}`, its 32-byte SHA-256 digest.
 * @param public_key The signer's public key.
 * @return Nothing; `invalid_signature` for an r or an s that is 0 or not below n, and a high S
 * under `low_s_only`, refused before the backend, and a signature that does not verify. A digest
 * whose value modulo n is 0 (32 zero bytes, or n itself), which no SHA-256 of a message gives in
 * practice, is refused too: BearSSL's verification refuses a zero multiplier.
 */
template <class Backend, class Policy, class Signature, class Input>
[[nodiscard]] boost::system::result<void> verify(
    [[maybe_unused]] signing_schemes::ecdsa_sha256_t signing_scheme,
    [[maybe_unused]] Policy verification_policy, Signature const& signature_value,
    Input const& signing_input,
    curves::p256::basic_public_key<Backend> const& public_key) noexcept {
    secure::timing_guard const timing_scope;
    static_assert(
        detail::waits_synchronously_v<Backend>,
        "webcpp::crypto: verify on this backend completes asynchronously: call async_verify.");
    if constexpr (detail::waits_synchronously_v<Backend>) {
        if constexpr (detail::check_policy<Policy, signing_schemes::ecdsa_sha256_t,
                                           curves::p256::basic_public_key<Backend>>()) {
            auto const wait_result = detail::synchronous_wait<Backend>::allowed();
            if (!wait_result) {
                return wait_result.error();
            }
            return detail::p256_verify<Backend, Policy>(
                detail::checked_signature_bytes<curves::p256::ecdsa_signature,
                                                signing_schemes::ecdsa_sha256_t>(signature_value),
                signing_input, detail::p_curve_access::point(public_key));
        } else {
            // Never compiled into a program: check_policy stopped the build.
            return error::invalid_signature;
        }
    } else {
        // Never compiled into a program: the assertion above stopped the build.
        return error::invalid_signature;
    }
}

}  // namespace webcpp::crypto

namespace webcpp::crypto::detail {

/**
 * A P-256 public key's formats are P-256's (`curves/p256/formats.hpp`).
 *
 * @tparam Backend The key's backend.
 */
template <class Backend>
inline constexpr curve_id curve_of_v<curves::p256::basic_public_key<Backend>> = curve_id::p256;

/**
 * A P-256 key pair's formats are P-256's.
 *
 * @tparam Backend The key pair's backend.
 */
template <class Backend>
inline constexpr curve_id curve_of_v<curves::p256::basic_keypair<Backend>> = curve_id::p256;

/** A P-256 ECDSA signature's formats are P-256's. */
template <>
inline constexpr curve_id curve_of_v<curves::p256::ecdsa_signature> = curve_id::p256;

/**
 * A P-256 key pair signs with ECDSA over SHA-256.
 *
 * @tparam Backend The key pair's backend.
 */
template <class Backend>
inline constexpr bool
    signs_with_v<curves::p256::basic_keypair<Backend>, signing_schemes::ecdsa_sha256_t> = true;

/**
 * A P-256 public key verifies ECDSA over SHA-256.
 *
 * @tparam Backend The public key's backend.
 */
template <class Backend>
inline constexpr bool
    verifies_with_v<curves::p256::basic_public_key<Backend>, signing_schemes::ecdsa_sha256_t> =
        true;

/**
 * Whether the P-256 engine `Engine` signs a digest, as a query: `true` for an engine no backend's
 * header specialises, taken at its word (its generated refusal is the key pair's to say, when the
 * program uses it), else whether it has `backend::p256_ecdsa_signing`. The concept is formed only
 * for a specialised engine, so that asking never instantiates a refusing primary.
 *
 * @tparam Engine The P-256 engine of the key pair's backend.
 * @return Whether `can_sign` admits a prehashed digest.
 */
template <class Engine>
consteval bool p256_signs_digest() noexcept {
    if constexpr (!specialized_engine_v<Engine>) {
        return true;
    } else {
        return backend::p256_ecdsa_signing<Engine>;
    }
}

/**
 * Whether the P-256 engine `Engine` verifies a digest, as `p256_signs_digest` asks the signing
 * form.
 *
 * @tparam Engine The P-256 engine of the key's backend.
 * @return Whether `can_verify` admits a prehashed digest.
 */
template <class Engine>
consteval bool p256_verifies_digest() noexcept {
    if constexpr (!specialized_engine_v<Engine>) {
        return true;
    } else {
        return backend::p256_ecdsa_verifying<Engine>;
    }
}

/**
 * A P-256 key pair signs a digest where its backend's engine has the digest form,
 * `capabilities::p256_ecdsa_signing`, as `sign` of `signing_schemes::prehashed` asks it.
 *
 * @tparam Backend The key pair's backend.
 */
template <class Backend>
inline constexpr bool
    signs_digest_v<curves::p256::basic_keypair<Backend>, signing_schemes::ecdsa_sha256_t> =
        p256_signs_digest<p_curve_engine<families::p256, Backend>>();

/**
 * A P-256 public key verifies a digest where its backend's engine has the digest form,
 * `capabilities::p256_ecdsa_verifying`, as `verify` of `signing_schemes::prehashed` asks it.
 *
 * @tparam Backend The public key's backend.
 */
template <class Backend>
inline constexpr bool
    verifies_digest_v<curves::p256::basic_public_key<Backend>, signing_schemes::ecdsa_sha256_t> =
        p256_verifies_digest<p_curve_engine<families::p256, Backend>>();

/**
 * A P-256 key pair's signature under ECDSA over SHA-256, `curves::p256::ecdsa_signature`.
 *
 * @tparam Backend The key's backend.
 */
template <class Backend>
struct signature_of<curves::p256::basic_keypair<Backend>, signing_schemes::ecdsa_sha256_t> {
    /** The signature type. */
    using type = curves::p256::ecdsa_signature;
};

/**
 * A P-256 public key's signature under ECDSA over SHA-256, `curves::p256::ecdsa_signature`.
 *
 * @tparam Backend The key's backend.
 */
template <class Backend>
struct signature_of<curves::p256::basic_public_key<Backend>, signing_schemes::ecdsa_sha256_t> {
    /** The signature type. */
    using type = curves::p256::ecdsa_signature;
};

/**
 * A P-256 key pair's backend.
 *
 * @tparam Backend The key pair's backend.
 */
template <class Backend>
struct key_backend<curves::p256::basic_keypair<Backend>> {
    /** The backend. */
    using type = Backend;
};

/**
 * A P-256 public key's backend.
 *
 * @tparam Backend The public key's backend.
 */
template <class Backend>
struct key_backend<curves::p256::basic_public_key<Backend>> {
    /** The backend. */
    using type = Backend;
};

/**
 * ECDSA over SHA-256 on a P-256 public key accepts `low_s_only` and `any_s` (design D9): the
 * first for a signature crypto made, the second for WebCrypto's and a passkey's, whose S may be
 * high.
 *
 * @tparam Backend The public key's backend.
 */
template <class Backend>
struct accepted_policies<signing_schemes::ecdsa_sha256_t, curves::p256::basic_public_key<Backend>> {
    /** The policies. */
    using type = policy_list<verification_policies::low_s_only_t, verification_policies::any_s_t>;
};

/**
 * `crypto::verify` of ECDSA over SHA-256 against a P-256 public key is P-256's, so that the
 * catch-all steps aside.
 *
 * @tparam Backend The public key's backend.
 */
template <class Backend>
inline constexpr bool
    has_verifier_v<signing_schemes::ecdsa_sha256_t, curves::p256::basic_public_key<Backend>> = true;

/**
 * P-256's engine on a backend whose header does not specialise it: the family's refusal, which
 * names what the program needs (`detail/capabilities.hpp`). Its functions are never called: the
 * refusal stops the build where the class is instantiated, and they keep the compiler from adding
 * errors of their own after it; those that answer fail closed, `backend_failure` or `false`.
 */
template <class Backend>
struct p_curve_engine<families::p256, Backend> {
    WEBCPP_CRYPTO_DETAIL_REFUSE_P256(Backend);

    /** Never called; fails closed. */
    template <class... Arguments>
    [[nodiscard]] static boost::system::result<void> import_secret(
        Arguments&&... /*arguments*/) noexcept {
        return error::backend_failure;
    }

    /** Never called; fails closed. */
    template <class... Arguments>
    [[nodiscard]] static bool valid_point(Arguments&&... /*arguments*/) noexcept {
        return false;
    }

    /** Never called; fails closed: nothing written. */
    template <class... Arguments>
    [[nodiscard]] static bool decompress(Arguments&&... /*arguments*/) noexcept {
        return false;
    }

    /** Never called; fails closed. */
    template <class... Arguments>
    [[nodiscard]] static boost::system::result<void> sign(Arguments&&... /*arguments*/) noexcept {
        return error::backend_failure;
    }

    /** Never called; fails closed. */
    template <class... Arguments>
    [[nodiscard]] static boost::system::result<void> ecdh_x(Arguments&&... /*arguments*/) noexcept {
        return error::backend_failure;
    }

    /** Never called; fails closed. */
    template <class... Arguments>
    [[nodiscard]] static bool verify(Arguments&&... /*arguments*/) noexcept {
        return false;
    }

    /** Never called; fails closed: nothing written. */
    template <class... Arguments>
    [[nodiscard]] static std::size_t to_der(Arguments&&... /*arguments*/) noexcept {
        return 0;
    }

    /** Never called; fails closed. */
    template <class... Arguments>
    [[nodiscard]] static bool from_der(Arguments&&... /*arguments*/) noexcept {
        return false;
    }

    /** Never called; fails closed. */
    template <class... Arguments>
    [[nodiscard]] static boost::system::result<void> public_key(
        Arguments&&... /*arguments*/) noexcept {
        return error::backend_failure;
    }

    /** Never called; fails closed. */
    template <class... Arguments>
    [[nodiscard]] static boost::system::result<void> export_secret(
        Arguments&&... /*arguments*/) noexcept {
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

// The default backend's engine, when the program links it (design D32): BearSSL on every target.
// Its header specialises it for this header, wherever it was first included.
#if defined(WEBCPP_CRYPTO_DETAIL_DEFAULT_P256_BEARSSL) && defined(WEBCPP_CRYPTO_HAS_BEARSSL)
#include <webcpp/crypto/backends/bearssl.hpp>

// The key pair concepts (design D4), on the family's default backend: it signs and agrees.
static_assert(
    ::webcpp::crypto::keypair<
        ::webcpp::crypto::curves::p256::basic_keypair<::webcpp::crypto::backends::bearssl>>,
    "webcpp::crypto: P-256's key pair meets crypto::keypair.");
static_assert(
    ::webcpp::crypto::signing_keypair<
        ::webcpp::crypto::curves::p256::basic_keypair<::webcpp::crypto::backends::bearssl>>,
    "webcpp::crypto: P-256's key pair meets crypto::signing_keypair.");
static_assert(
    ::webcpp::crypto::agreement_keypair<
        ::webcpp::crypto::curves::p256::basic_keypair<::webcpp::crypto::backends::bearssl>>,
    "webcpp::crypto: P-256's key pair meets crypto::agreement_keypair.");
#endif

#endif  // WEBCPP_CRYPTO_CURVES_P256_HPP
