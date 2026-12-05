// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

#ifndef WEBCPP_CRYPTO_DETAIL_BACKEND_SECP256K1_HPP
#define WEBCPP_CRYPTO_DETAIL_BACKEND_SECP256K1_HPP

#include <webcpp/crypto/detail/backend/common.hpp>
#include <webcpp/crypto/detail/backend/keys.hpp>

#include <concepts>
#include <cstddef>
#include <cstdint>
#include <span>

/**
 * secp256k1's capabilities (design D4, D8): the key ones per @ref key_import and its siblings, over
 * the shared @ref secret_key_size, then one concept per protocol.
 *
 * secp256k1's engines are `detail::secp256k1_engine<Capability, Backend>`, one specialization per
 * capability tag of @ref secp256k1_capabilities. The key engine holds the key pair's state; every
 * other engine has none of its own and reads the key engine's, which it names `key_state` (as
 * Ed25519ph names its key engine). The curve's public data are the engines' own types, which every
 * engine that takes one names: a point (`point`), an x-only key (`xonly_point`), and MuSig2's and
 * silent payments' objects. The public types hold those values and hand them to the engines; a
 * function over many objects carves arrays of pointers to them from the caller's workspace and
 * passes the arrays.
 */
namespace webcpp::crypto::detail::backend {

/** The size of a SEC1 compressed point: 02 or 03, then x. */
inline constexpr std::size_t secp256k1_compressed_size = 33;
/** The size of a SEC1 uncompressed point: 04, x, y. */
inline constexpr std::size_t secp256k1_uncompressed_size = 65;
/** The size of a BIP340 x-only key, of a digest, of a tweak and of the randomness inputs. */
inline constexpr std::size_t secp256k1_element_size = 32;
/** The size of an ECDSA or a Schnorr signature: r then s, or BIP340's R.x then s. */
inline constexpr std::size_t secp256k1_signature_size = 64;
/** The size of a recoverable signature: r, s, then the recovery id. */
inline constexpr std::size_t secp256k1_recoverable_size = 65;
/** The longest strict DER form of an ECDSA signature. */
inline constexpr std::size_t secp256k1_der_max_size = 72;
/** The size of an ElligatorSwift encoding. */
inline constexpr std::size_t secp256k1_ellswift_size = 64;
/** The size of a MuSig2 public or aggregate nonce: two compressed points. */
inline constexpr std::size_t secp256k1_musig_nonce_size = 66;
/** The size of a serialized silent payments outpoint, the smallest of a transaction. */
inline constexpr std::size_t secp256k1_outpoint_size = 36;

/** The capability tags of `secp256k1_engine<Capability, Backend>` (design D8). */
namespace secp256k1_capabilities {

/** The key pair: import, public, export, and the key pair's own x-only form. */
struct key {};

/** The public points and x-only keys: parse, serialize, compare, the x-only form. */
struct point {};

/** ECDSA over a 32-byte digest, and its signature's forms: low S and DER. */
struct ecdsa {};

/** BIP340's Schnorr signatures. */
struct schnorr {};

/** Recoverable ECDSA: the signature with its recovery id, and the key it recovers. */
struct recoverable {};

/** ECDH in its three forms: the shared x, libsecp256k1's hashed form and the shared point. */
struct ecdh {};

/** The tweaks of secret keys, points, x-only keys and key pairs, and the sum of points. */
struct tweak {};

/** ElligatorSwift's encoding and BIP 324's key exchange. */
struct ellswift {};

/** MuSig2 (BIP327). */
struct musig {};

/** Silent payments (BIP352). */
struct silent_payments {};

}  // namespace secp256k1_capabilities

/**
 * secp256k1 from its secret key, in a signing context of its own: `context_size()`, the bytes the
 * public layer allocates for it (an engine never allocates, design D2); `valid_secret(secret)`,
 * the secret's check before any allocation; `start(state, storage, seed)`, the context made in
 * that storage and randomised; then `import_secret`. `reset` destroys the context and leaves its
 * storage to the public layer.
 */
template <class Engine>
concept secp256k1_import =
    key_import<Engine> && requires(Engine::state& engine_state, void* context_storage,
                                   std::span<std::uint8_t const, secret_key_size> secret_bytes) {
        { Engine::context_size() } noexcept -> std::same_as<std::size_t>;
        { Engine::valid_secret(secret_bytes) } noexcept -> std::same_as<bool>;
        { Engine::start(engine_state, context_storage, secret_bytes) } noexcept -> fallible;
    };
/** secp256k1 drawn by the backend. */
template <class Engine>
concept secp256k1_generate = key_generate<Engine>;

/**
 * secp256k1's public key: `public_key(state, out)`, compressed, as every curve's; and the key's
 * `point` (`public_point(state, point)`) and BIP340 x-only form with the parity of its y
 * (`xonly_key(state, xonly, parity)`), both public, which the curve's public types hold.
 */
template <class Engine>
concept secp256k1_public = key_public<Engine, secp256k1_compressed_size> &&
                           requires(Engine::state const& engine_state, Engine::point& point_output,
                                    Engine::xonly_point& xonly_output, int& parity_output) {
                               {
                                   Engine::public_point(engine_state, point_output)
                               } noexcept -> std::same_as<void>;
                               {
                                   Engine::xonly_key(engine_state, xonly_output, parity_output)
                               } noexcept -> std::same_as<void>;
                           };

/** secp256k1's secret key back. */
template <class Engine>
concept secp256k1_export = key_export<Engine>;

/**
 * The points and x-only keys, on public data and with no state: `parse` (a SEC1 point of 33 or 65
 * bytes, a predicate), `serialize` in both forms, `compare` (a total order, negative, zero or
 * positive), `to_xonly` (the parity dropped), and the x-only key's `parse_xonly`,
 * `serialize_xonly` and `compare_xonly`.
 */
template <class Engine>
concept secp256k1_point =
    requires(std::span<std::uint8_t const> encoded_bytes, Engine::point& point_output,
             Engine::point const& point_value,
             std::span<std::uint8_t, secp256k1_compressed_size> compressed_output,
             std::span<std::uint8_t, secp256k1_uncompressed_size> uncompressed_output,
             std::span<std::uint8_t const, secp256k1_element_size> xonly_bytes,
             Engine::xonly_point& xonly_output, Engine::xonly_point const& xonly_value,
             std::span<std::uint8_t, secp256k1_element_size> xonly_bytes_output) {
        { Engine::parse(encoded_bytes, point_output) } noexcept -> std::same_as<bool>;
        { Engine::serialize(point_value, compressed_output) } noexcept -> std::same_as<void>;
        { Engine::serialize(point_value, uncompressed_output) } noexcept -> std::same_as<void>;
        { Engine::compare(point_value, point_value) } noexcept -> std::same_as<int>;
        { Engine::to_xonly(point_value, xonly_output) } noexcept -> std::same_as<void>;
        { Engine::parse_xonly(xonly_bytes, xonly_output) } noexcept -> std::same_as<bool>;
        { Engine::serialize_xonly(xonly_value, xonly_bytes_output) } noexcept -> std::same_as<void>;
        { Engine::compare_xonly(xonly_value, xonly_value) } noexcept -> std::same_as<int>;
    };

/**
 * `sign(key_state, digest, extra_entropy, signature)`: ECDSA over a 32-byte digest, RFC 6979's
 * nonce with `extra_entropy` (empty, or 32 bytes mixed in: hedged; another size is refused), the
 * signature r || s, low S.
 */
template <class Engine>
concept secp256k1_ecdsa_signing =
    requires(Engine::key_state const& key_state,
             std::span<std::uint8_t const, secp256k1_element_size> digest_bytes,
             std::span<std::uint8_t const> extra_entropy,
             std::span<std::uint8_t, secp256k1_signature_size> signature_output) {
        {
            Engine::sign(key_state, digest_bytes, extra_entropy, signature_output)
        } noexcept -> fallible;
    };

/** `verify(point, digest, signature)`: on public data, a predicate; a high S does not verify. */
template <class Engine>
concept secp256k1_ecdsa_verifying =
    requires(Engine::point const& point_value,
             std::span<std::uint8_t const, secp256k1_element_size> digest_bytes,
             std::span<std::uint8_t const, secp256k1_signature_size> signature_bytes) {
        {
            Engine::verify(point_value, digest_bytes, signature_bytes)
        } noexcept -> std::same_as<bool>;
    };

/**
 * An ECDSA signature's forms, on public data: `valid_compact` (0 < r, s < n), `is_low_s`,
 * `low_s(signature, low, was_high)` (false when not valid), `to_der(signature, der, size)` (false
 * when not valid) and `from_der(der, signature)` (false for anything that is not strict DER of a
 * valid signature).
 */
template <class Engine>
concept secp256k1_ecdsa_forms =
    requires(std::span<std::uint8_t const, secp256k1_signature_size> signature_bytes,
             std::span<std::uint8_t, secp256k1_signature_size> signature_output, bool& was_high,
             std::span<std::uint8_t, secp256k1_der_max_size> der_output, std::size_t& der_size,
             std::span<std::uint8_t const> der_bytes) {
        { Engine::valid_compact(signature_bytes) } noexcept -> std::same_as<bool>;
        { Engine::is_low_s(signature_bytes) } noexcept -> std::same_as<bool>;
        {
            Engine::low_s(signature_bytes, signature_output, was_high)
        } noexcept -> std::same_as<bool>;
        { Engine::to_der(signature_bytes, der_output, der_size) } noexcept -> std::same_as<bool>;
        { Engine::from_der(der_bytes, signature_output) } noexcept -> std::same_as<bool>;
    };

/**
 * `sign(key_state, message, auxiliary_random, signature)`: BIP340's Schnorr signature of a message
 * of any length, with its 32 bytes of auxiliary randomness.
 */
template <class Engine>
concept secp256k1_schnorr_signing =
    requires(Engine::key_state const& key_state, std::span<std::uint8_t const> message_bytes,
             std::span<std::uint8_t const, secp256k1_element_size> auxiliary_random,
             std::span<std::uint8_t, secp256k1_signature_size> signature_output) {
        {
            Engine::sign(key_state, message_bytes, auxiliary_random, signature_output)
        } noexcept -> fallible;
    };

/** `verify(xonly_point, message, signature)`: on public data, a predicate. */
template <class Engine>
concept secp256k1_schnorr_verifying =
    requires(Engine::xonly_point const& xonly_value, std::span<std::uint8_t const> message_bytes,
             std::span<std::uint8_t const, secp256k1_signature_size> signature_bytes) {
        {
            Engine::verify(xonly_value, message_bytes, signature_bytes)
        } noexcept -> std::same_as<bool>;
    };

/**
 * Recoverable ECDSA: `sign(key_state, digest, signature)`, r, s and the recovery id; and
 * `recover(signature, digest, point)`, a predicate on public data that refuses an id above 3; a
 * high S is the caller's to refuse first, with the ECDSA engine's `is_low_s`.
 */
template <class Engine>
concept secp256k1_recoverable =
    requires(Engine::key_state const& key_state,
             std::span<std::uint8_t const, secp256k1_element_size> digest_bytes,
             std::span<std::uint8_t, secp256k1_recoverable_size> signature_output,
             std::span<std::uint8_t const, secp256k1_recoverable_size> signature_bytes,
             Engine::point& point_output) {
        { Engine::sign(key_state, digest_bytes, signature_output) } noexcept -> fallible;
        {
            Engine::recover(signature_bytes, digest_bytes, point_output)
        } noexcept -> std::same_as<bool>;
    };

/**
 * ECDH with a peer's point: `shared_x` (the shared point's x), `shared_hashed` (libsecp256k1's
 * SHA-256 of the compressed shared point) and `shared_point` (SEC1 uncompressed), each a secret.
 */
template <class Engine>
concept secp256k1_ecdh =
    requires(Engine::key_state const& key_state, Engine::point const& peer_point,
             std::span<std::uint8_t, secp256k1_element_size> shared_output,
             std::span<std::uint8_t, secp256k1_uncompressed_size> point_output) {
        { Engine::shared_x(key_state, peer_point, shared_output) } noexcept -> fallible;
        { Engine::shared_hashed(key_state, peer_point, shared_output) } noexcept -> fallible;
        { Engine::shared_point(key_state, peer_point, point_output) } noexcept -> fallible;
    };

/**
 * The tweaks: of a secret key (`secret_add`, `secret_mul`, `secret_negate`, the key checked first,
 * each refusing with `invalid_secret_key`), of a point in place (`point_add`, `point_mul`,
 * `point_negate`, predicates), of an x-only key (`xonly_add`, the tweaked key and its parity, and
 * `xonly_check`, BIP341's commitment check), of a key pair in place (`key_xonly_add`), and the sum
 * of points (`combine`, over an array of pointers the caller carved).
 */
template <class Engine>
concept secp256k1_tweak = requires(
    Engine::key_state& key_state,
    std::span<std::uint8_t const, secp256k1_element_size> secret_bytes,
    std::span<std::uint8_t const, secp256k1_element_size> tweak_bytes,
    std::span<std::uint8_t, secp256k1_element_size> secret_output, Engine::point& point_value,
    Engine::xonly_point const& xonly_value, Engine::xonly_point& xonly_output, int& parity_output,
    int parity_value, std::span<typename Engine::point const* const> point_pointers) {
    { Engine::secret_add(secret_bytes, tweak_bytes, secret_output) } noexcept -> fallible;
    { Engine::secret_mul(secret_bytes, tweak_bytes, secret_output) } noexcept -> fallible;
    { Engine::secret_negate(secret_bytes, secret_output) } noexcept -> fallible;
    { Engine::point_add(point_value, tweak_bytes) } noexcept -> std::same_as<bool>;
    { Engine::point_mul(point_value, tweak_bytes) } noexcept -> std::same_as<bool>;
    { Engine::point_negate(point_value) } noexcept -> std::same_as<bool>;
    {
        Engine::xonly_add(xonly_value, tweak_bytes, xonly_output, parity_output)
    } noexcept -> std::same_as<bool>;
    {
        Engine::xonly_check(xonly_value, tweak_bytes, xonly_value, parity_value)
    } noexcept -> std::same_as<bool>;
    { Engine::key_xonly_add(key_state, tweak_bytes) } noexcept -> std::same_as<bool>;
    { Engine::combine(point_pointers, point_value) } noexcept -> std::same_as<bool>;
};

/**
 * ElligatorSwift: `encode(point, randomness, encoding)` and `decode(encoding, point)` on public
 * data, `create(key_state, randomness, encoding)` from the key pair, and BIP 324's
 * `xdh(key_state, initiator, responder, responder_side, shared)`.
 */
template <class Engine>
concept secp256k1_ellswift =
    requires(Engine::key_state const& key_state, Engine::point const& point_value,
             Engine::point& point_output,
             std::span<std::uint8_t const, secp256k1_element_size> randomness_bytes,
             std::span<std::uint8_t, secp256k1_ellswift_size> encoding_output,
             std::span<std::uint8_t const, secp256k1_ellswift_size> encoding_bytes,
             bool responder_side, std::span<std::uint8_t, secp256k1_element_size> shared_output) {
        {
            Engine::encode(point_value, randomness_bytes, encoding_output)
        } noexcept -> std::same_as<void>;
        { Engine::decode(encoding_bytes, point_output) } noexcept -> std::same_as<void>;
        { Engine::create(key_state, randomness_bytes, encoding_output) } noexcept -> fallible;
        {
            Engine::xdh(key_state, encoding_bytes, encoding_bytes, responder_side, shared_output)
        } noexcept -> fallible;
    };

/**
 * MuSig2 over the engine's objects (`key_cache`, `public_nonce`, `aggregate_nonce`, `session`,
 * `partial_signature`, `secret_nonce`): key aggregation and its tweaks, nonce generation (from the
 * session's randomness, which the engine zeroes), nonce aggregation and processing, partial
 * signing, verifying and aggregation, and the serial forms.
 */
template <class Engine>
concept secp256k1_musig = requires(
    Engine::key_state const& key_state, Engine::point const& point_value,
    Engine::point& point_output, Engine::key_cache& cache_output,
    Engine::key_cache const& cache_value, Engine::public_nonce& public_output,
    Engine::public_nonce const& public_value, Engine::aggregate_nonce& aggregate_output,
    Engine::aggregate_nonce const& aggregate_value, Engine::session& session_output,
    Engine::session const& session_value, Engine::partial_signature& partial_output,
    Engine::partial_signature const& partial_value, Engine::secret_nonce& secret_value,
    std::span<typename Engine::point const* const> point_pointers,
    std::span<typename Engine::public_nonce const* const> nonce_pointers,
    std::span<typename Engine::partial_signature const* const> partial_pointers,
    std::span<std::uint8_t const, secp256k1_element_size> element_bytes,
    std::span<std::uint8_t, secp256k1_element_size> random_bytes,
    std::span<std::uint8_t const> optional_bytes,
    std::span<std::uint8_t, secp256k1_signature_size> signature_output,
    std::span<std::uint8_t const, secp256k1_musig_nonce_size> nonce_bytes,
    std::span<std::uint8_t, secp256k1_musig_nonce_size> nonce_output,
    std::span<std::uint8_t, secp256k1_element_size> element_output) {
    { Engine::key_aggregate(point_pointers, cache_output) } noexcept -> std::same_as<bool>;
    { Engine::aggregate_point(cache_value, point_output) } noexcept -> std::same_as<void>;
    { Engine::tweak_add(cache_output, element_bytes) } noexcept -> std::same_as<bool>;
    { Engine::tweak_xonly_add(cache_output, element_bytes) } noexcept -> std::same_as<bool>;
    {
        Engine::nonce_generate(key_state, random_bytes, optional_bytes, cache_value, optional_bytes,
                               secret_value, public_output)
    } noexcept -> fallible;
    { Engine::nonce_aggregate(nonce_pointers, aggregate_output) } noexcept -> std::same_as<bool>;
    {
        Engine::nonce_process(aggregate_value, element_bytes, cache_value, session_output)
    } noexcept -> std::same_as<bool>;
    {
        Engine::partial_sign(key_state, secret_value, cache_value, session_value, partial_output)
    } noexcept -> fallible;
    {
        Engine::partial_verify(partial_value, public_value, point_value, cache_value, session_value)
    } noexcept -> std::same_as<bool>;
    {
        Engine::partial_aggregate(session_value, partial_pointers, signature_output)
    } noexcept -> std::same_as<bool>;
    { Engine::parse(nonce_bytes, public_output) } noexcept -> std::same_as<bool>;
    { Engine::serialize(public_value, nonce_output) } noexcept -> std::same_as<void>;
    { Engine::parse(nonce_bytes, aggregate_output) } noexcept -> std::same_as<bool>;
    { Engine::serialize(aggregate_value, nonce_output) } noexcept -> std::same_as<void>;
    { Engine::parse(element_bytes, partial_output) } noexcept -> std::same_as<bool>;
    { Engine::serialize(partial_value, element_output) } noexcept -> std::same_as<void>;
};

/**
 * Silent payments over the engine's objects (`recipient`, `summary`, `found_output`): the sender's
 * outputs from the inputs' key pairs (a group past BIP 352's limit told apart by
 * `over_group_limit`), a label of a scan key, a labelled spend key, the summary of a transaction's
 * inputs, and the recipient's scan, whose found outputs the caller reads through
 * `found_output_key`, `found_tweak` and `found_label`. A scan with labels calls back through a
 * `label_lookup` the caller passes; a null one scans without labels. An empty span of inputs
 * passes a null data, as libsecp256k1 requires of a side with no input.
 */
template <class Engine>
concept secp256k1_silent_payments = requires(
    Engine::key_state const& key_state, Engine::point const& point_value,
    Engine::point& point_output, Engine::recipient& recipient_output,
    std::span<typename Engine::recipient const*> recipient_pointers,
    std::span<typename Engine::xonly_point*> xonly_outputs,
    std::span<typename Engine::xonly_point const* const> xonly_pointers,
    std::span<typename Engine::point const* const> point_pointers,
    std::span<typename Engine::key_handle const> key_handles,
    std::span<std::uint8_t const* const> secret_pointers,
    std::span<std::uint8_t const, secp256k1_outpoint_size> outpoint_bytes,
    std::uint32_t label_number, std::span<std::uint8_t, secp256k1_compressed_size> label_output,
    std::span<std::uint8_t const, secp256k1_compressed_size> label_bytes,
    std::span<std::uint8_t, secp256k1_element_size> element_output, Engine::summary& summary_output,
    Engine::summary const& summary_value, std::span<typename Engine::found_output*> found_pointers,
    std::uint32_t& found_count, Engine::label_lookup const* label_lookup,
    Engine::found_output const& found_value) {
    { Engine::key_handle_of(key_state) } noexcept -> std::same_as<typename Engine::key_handle>;
    {
        Engine::make_recipient(point_value, point_value, std::size_t{}, recipient_output)
    } noexcept -> std::same_as<void>;
    {
        Engine::create_outputs(key_state, xonly_outputs, recipient_pointers, outpoint_bytes,
                               key_handles, secret_pointers)
    } noexcept -> std::same_as<bool>;
    { Engine::over_group_limit(recipient_pointers) } noexcept -> std::same_as<bool>;
    {
        Engine::create_label(key_state, label_number, label_output, element_output)
    } noexcept -> fallible;
    { Engine::labeled_spend_key(point_value, label_bytes, point_output) } noexcept -> fallible;
    {
        Engine::make_summary(outpoint_bytes, xonly_pointers, point_pointers, summary_output)
    } noexcept -> std::same_as<bool>;
    {
        Engine::scan(key_state, summary_value, point_value, xonly_pointers, found_pointers,
                     found_count, label_lookup)
    } noexcept -> fallible;
    { Engine::found_output_key(found_value, element_output) } noexcept -> std::same_as<void>;
    {
        Engine::found_tweak(found_value)
    } noexcept -> std::same_as<std::span<std::uint8_t const, secp256k1_element_size>>;
    { Engine::found_label(found_value, label_output) } noexcept -> std::same_as<bool>;
};

}  // namespace webcpp::crypto::detail::backend

#endif  // WEBCPP_CRYPTO_DETAIL_BACKEND_SECP256K1_HPP
