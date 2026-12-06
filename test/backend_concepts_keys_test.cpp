// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// The key capability concepts of detail::backend (backend-concepts design D3, D4): Ed25519's,
// X25519's and P-256's, split by import, generate, public, use and export; P-256's points and DER;
// and the entropy source.
//
// - The shipped engines whose shape is already the concepts' satisfy them: Ed25519's verifying and
//   Ed25519ph on libsodium, P-256's points, verifying and DER on BearSSL. The key engines take the
//   concepts' names (`import_secret`, `public_key`, `export_secret`, `move`) in task 2.1, which
//   asserts them in the backend headers.
// - For each curve a stand-in engine (support/backend_stand_in.hpp) satisfies every concept of the
//   curve when complete and fails them with any one operation missing, not noexcept or of another
//   result, or any one size or type parameter of another shape (a fixed-extent view where the
//   concept passes a dynamic one, a view where it passes a byte).
// - An opaque key (design D3), a stand-in without import and export, satisfies generate, public and
//   every use, and neither import nor export.
// - P-256 signs and verifies in a digest form, a message form or both: a WebCrypto-like engine with
//   the message form alone satisfies it and not the digest one.

#include "support/backend_stand_in.hpp"

#include <webcpp/crypto/config.hpp>
#include <webcpp/crypto/curves/ed25519.hpp>
#include <webcpp/crypto/curves/p256.hpp>
#include <webcpp/crypto/curves/x25519.hpp>
#include <webcpp/crypto/detail/backend/ed25519.hpp>
#include <webcpp/crypto/detail/backend/entropy.hpp>
#include <webcpp/crypto/detail/backend/keys.hpp>
#include <webcpp/crypto/detail/backend/p256.hpp>
#include <webcpp/crypto/detail/backend/x25519.hpp>

#include <cstddef>
#include <cstdint>

namespace backend = webcpp::crypto::detail::backend;
namespace detail = webcpp::crypto::detail;
namespace families = webcpp::crypto::families;
namespace backends = webcpp::crypto::backends;

namespace {

// The shipped curve engines, every concept their table cells promise: their backend headers
// assert the same after each specialization (design D5), and this test names them again.

#ifdef WEBCPP_CRYPTO_HAS_SODIUM
using sodium_ed25519 = detail::ed25519_engine<families::ed25519, backends::sodium>;
static_assert(backend::ed25519_import<sodium_ed25519> && backend::ed25519_public<sodium_ed25519> &&
              backend::ed25519_export<sodium_ed25519>);
static_assert(backend::ed25519_signing<sodium_ed25519> &&
              backend::ed25519_verifying<sodium_ed25519> &&
              backend::ed25519_to_x25519<sodium_ed25519>);
static_assert(
    backend::ed25519ph<detail::ed25519ph_engine<webcpp::crypto::tags::ed25519ph, backends::sodium>,
                       sodium_ed25519>);

using sodium_x25519 = detail::x25519_engine<families::x25519, backends::sodium>;
static_assert(backend::x25519_import<sodium_x25519> && backend::x25519_public<sodium_x25519> &&
              backend::x25519_export<sodium_x25519> && backend::x25519_agreement<sodium_x25519>);
#endif

#ifdef WEBCPP_CRYPTO_HAS_BEARSSL
using bearssl_p256 = detail::p_curve_engine<families::p256, backends::bearssl>;
static_assert(backend::p256_import<bearssl_p256> && backend::p256_public<bearssl_p256> &&
              backend::p256_export<bearssl_p256>);
static_assert(backend::p256_point<bearssl_p256> && backend::p256_ecdsa_signing<bearssl_p256> &&
              backend::p256_ecdsa_verifying<bearssl_p256> && backend::p256_ecdh<bearssl_p256>);
static_assert(backend::ecdsa_der<bearssl_p256>);
#endif

using backend_stand_in::const_bytes;
using backend_stand_in::defect;
using backend_stand_in::done;
using backend_stand_in::first_op;
using backend_stand_in::flaw;
using backend_stand_in::move_op;
using backend_stand_in::nothrow;
using backend_stand_in::present;
using backend_stand_in::reset_op;
using backend_stand_in::result_of;
using backend_stand_in::result_void;
using backend_stand_in::shape_of;
using backend_stand_in::sized_input;
using backend_stand_in::sized_output;
using backend_stand_in::state_operations;
using backend_stand_in::state_type;

// The key capabilities every curve shares: import, generate, public and export.

inline constexpr int import_op = first_op;
inline constexpr int generate_op = first_op + 1;
inline constexpr int public_op = first_op + 2;
inline constexpr int export_op = first_op + 3;
inline constexpr int import_shape = first_op + 4;
inline constexpr int public_shape = first_op + 5;
inline constexpr int export_shape = first_op + 6;
/** The first number a curve's own operations and shapes take. */
inline constexpr int curve_op = first_op + 7;

/** A key engine whose public key has `PublicSize` bytes. */
template <defect Defect, std::size_t PublicSize>
struct key_stand_in : state_operations<Defect> {
    static result_of<Defect, import_op, result_void> import_secret(
        state_type& /*engine_state*/,
        sized_input<Defect, import_shape,
                    backend::secret_key_size> /*secret_bytes*/) noexcept(nothrow<Defect, import_op>)
        requires present<Defect, import_op>
    {
        return done<result_of<Defect, import_op, result_void>>();
    }

    static result_of<Defect, generate_op, result_void> generate(
        state_type& /*engine_state*/) noexcept(nothrow<Defect, generate_op>)
        requires present<Defect, generate_op>
    {
        return done<result_of<Defect, generate_op, result_void>>();
    }

    static result_of<Defect, public_op, result_void> public_key(
        state_type const& /*engine_state*/,
        sized_output<Defect, public_shape,
                     PublicSize> /*public_output*/) noexcept(nothrow<Defect, public_op>)
        requires present<Defect, public_op>
    {
        return done<result_of<Defect, public_op, result_void>>();
    }

    static result_of<Defect, export_op, result_void> export_secret(
        state_type const& /*engine_state*/,
        sized_output<Defect, export_shape,
                     backend::secret_key_size> /*secret_output*/) noexcept(nothrow<Defect,
                                                                                   export_op>)
        requires present<Defect, export_op>
    {
        return done<result_of<Defect, export_op, result_void>>();
    }
};

/** The defect that leaves `Operation` out. */
template <int Operation>
inline constexpr defect without = defect{.target = Operation, .kind = flaw::missing};

/** A view of any length, or a fixed-extent one under shape `Target`'s defect. */
template <defect Defect, int Target>
using dynamic_input = shape_of<Defect, Target, const_bytes, backend_stand_in::fixed_input<1>>;

// Ed25519: signing, verifying and the map to X25519, over the key capabilities.

inline constexpr int sign_op = curve_op;
inline constexpr int verify_op = curve_op + 1;
inline constexpr int x25519_secret_op = curve_op + 2;
inline constexpr int to_x25519_public_op = curve_op + 3;
inline constexpr int ed_sign_shape = curve_op + 4;
inline constexpr int ed_verify_key_shape = curve_op + 5;
inline constexpr int ed_verify_signature_shape = curve_op + 6;
inline constexpr int ed_x25519_secret_shape = curve_op + 7;
inline constexpr int ed_to_x25519_input_shape = curve_op + 8;
inline constexpr int ed_to_x25519_output_shape = curve_op + 9;
inline constexpr int ed_sign_message_shape = curve_op + 10;
inline constexpr int ed_verify_message_shape = curve_op + 11;

template <defect Defect>
struct ed25519_stand_in : key_stand_in<Defect, backend::ed25519_public_key_size> {
    static result_of<Defect, sign_op, result_void> sign(
        state_type const& /*engine_state*/,
        dynamic_input<Defect, ed_sign_message_shape> /*message_bytes*/,
        sized_output<Defect, ed_sign_shape, backend::ed25519_signature_size>
        /*signature_output*/) noexcept(nothrow<Defect, sign_op>)
        requires present<Defect, sign_op>
    {
        return done<result_of<Defect, sign_op, result_void>>();
    }

    static result_of<Defect, verify_op, result_void> verify(
        sized_input<Defect, ed_verify_key_shape, backend::ed25519_public_key_size>
        /*public_key*/,
        dynamic_input<Defect, ed_verify_message_shape> /*message_bytes*/,
        sized_input<Defect, ed_verify_signature_shape, backend::ed25519_signature_size>
        /*signature_bytes*/) noexcept(nothrow<Defect, verify_op>)
        requires present<Defect, verify_op>
    {
        return done<result_of<Defect, verify_op, result_void>>();
    }

    static result_of<Defect, x25519_secret_op, result_void> x25519_secret(
        state_type const& /*engine_state*/,
        sized_output<Defect, ed_x25519_secret_shape, backend::ed25519_x25519_key_size>
        /*secret_output*/) noexcept(nothrow<Defect, x25519_secret_op>)
        requires present<Defect, x25519_secret_op>
    {
        return done<result_of<Defect, x25519_secret_op, result_void>>();
    }

    static result_of<Defect, to_x25519_public_op, result_void> to_x25519_public(
        sized_input<Defect, ed_to_x25519_input_shape, backend::ed25519_public_key_size>
        /*public_key*/,
        sized_output<Defect, ed_to_x25519_output_shape, backend::ed25519_x25519_key_size>
        /*public_output*/) noexcept(nothrow<Defect, to_x25519_public_op>)
        requires present<Defect, to_x25519_public_op>
    {
        return done<result_of<Defect, to_x25519_public_op, result_void>>();
    }
};

template <defect Defect>
struct ed25519_satisfied {
    using engine = ed25519_stand_in<Defect>;
    static constexpr bool value =
        backend::ed25519_import<engine> && backend::ed25519_generate<engine> &&
        backend::ed25519_public<engine> && backend::ed25519_export<engine> &&
        backend::ed25519_signing<engine> && backend::ed25519_verifying<engine> &&
        backend::ed25519_to_x25519<engine>;
};

static_assert(backend_stand_in::rejects_every_defect<
              ed25519_satisfied, move_op, reset_op, import_op, generate_op, public_op, export_op,
              sign_op, verify_op, x25519_secret_op, to_x25519_public_op>);
static_assert(backend_stand_in::rejects_every_shape<
              ed25519_satisfied, import_shape, public_shape, export_shape, ed_sign_shape,
              ed_verify_key_shape, ed_verify_signature_shape, ed_x25519_secret_shape,
              ed_to_x25519_input_shape, ed_to_x25519_output_shape, ed_sign_message_shape,
              ed_verify_message_shape>);

// Ed25519ph over the complete Ed25519 stand-in: its own hashing state, no move.

using ed25519_key = ed25519_stand_in<defect{}>;
inline constexpr int begin_op = first_op;
inline constexpr int update_op = first_op + 1;
inline constexpr int ph_sign_op = first_op + 2;
inline constexpr int ph_verify_op = first_op + 3;
inline constexpr int sign_digest_op = first_op + 4;
inline constexpr int verify_digest_op = first_op + 5;
inline constexpr int ph_reset_op = first_op + 6;
inline constexpr int ph_key_state_shape = first_op + 7;
inline constexpr int ph_sign_shape = first_op + 8;
inline constexpr int ph_verify_key_shape = first_op + 9;
inline constexpr int ph_verify_signature_shape = first_op + 10;
inline constexpr int sign_digest_digest_shape = first_op + 11;
inline constexpr int sign_digest_key_state_shape = first_op + 12;
inline constexpr int sign_digest_output_shape = first_op + 13;
inline constexpr int verify_digest_key_shape = first_op + 14;
inline constexpr int verify_digest_digest_shape = first_op + 15;
inline constexpr int verify_digest_signature_shape = first_op + 16;
inline constexpr int update_piece_shape = first_op + 17;

/** The hashing state of Ed25519ph's stand-in. */
struct hashing_state {};

/** A key state that is not the key engine's. */
struct other_key_state {};

/** The key engine's state, or another type under shape `Target`'s defect. */
template <defect Defect, int Target>
using key_state = shape_of<Defect, Target, ed25519_key::state const&, other_key_state const&>;

template <defect Defect>
struct ed25519ph_stand_in {
    using state = hashing_state;

    static result_of<Defect, begin_op, result_void> begin(hashing_state& /*begun_state*/) noexcept(
        nothrow<Defect, begin_op>)
        requires present<Defect, begin_op>
    {
        return done<result_of<Defect, begin_op, result_void>>();
    }

    static result_of<Defect, update_op, void> update(
        hashing_state& /*begun_state*/,
        dynamic_input<Defect, update_piece_shape> /*piece_bytes*/) noexcept(nothrow<Defect,
                                                                                    update_op>)
        requires present<Defect, update_op>
    {
        return done<result_of<Defect, update_op, void>>();
    }

    static result_of<Defect, ph_sign_op, result_void> sign(
        hashing_state& /*begun_state*/, key_state<Defect, ph_key_state_shape> /*key_state*/,
        sized_output<Defect, ph_sign_shape, backend::ed25519_signature_size>
        /*signature_output*/) noexcept(nothrow<Defect, ph_sign_op>)
        requires present<Defect, ph_sign_op>
    {
        return done<result_of<Defect, ph_sign_op, result_void>>();
    }

    static result_of<Defect, ph_verify_op, result_void> verify(
        hashing_state& /*begun_state*/,
        sized_input<Defect, ph_verify_key_shape, backend::ed25519_public_key_size>
        /*public_key*/,
        sized_input<Defect, ph_verify_signature_shape, backend::ed25519_signature_size>
        /*signature_bytes*/) noexcept(nothrow<Defect, ph_verify_op>)
        requires present<Defect, ph_verify_op>
    {
        return done<result_of<Defect, ph_verify_op, result_void>>();
    }

    static result_of<Defect, sign_digest_op, result_void> sign_digest(
        key_state<Defect, sign_digest_key_state_shape> /*key_state*/,
        sized_input<Defect, sign_digest_digest_shape, backend::ed25519ph_digest_size>
        /*digest_bytes*/,
        sized_output<Defect, sign_digest_output_shape, backend::ed25519_signature_size>
        /*signature_output*/) noexcept(nothrow<Defect, sign_digest_op>)
        requires present<Defect, sign_digest_op>
    {
        return done<result_of<Defect, sign_digest_op, result_void>>();
    }

    static result_of<Defect, verify_digest_op, result_void> verify_digest(
        sized_input<Defect, verify_digest_key_shape, backend::ed25519_public_key_size>
        /*public_key*/,
        sized_input<Defect, verify_digest_digest_shape, backend::ed25519ph_digest_size>
        /*digest_bytes*/,
        sized_input<Defect, verify_digest_signature_shape, backend::ed25519_signature_size>
        /*signature_bytes*/) noexcept(nothrow<Defect, verify_digest_op>)
        requires present<Defect, verify_digest_op>
    {
        return done<result_of<Defect, verify_digest_op, result_void>>();
    }

    static result_of<Defect, ph_reset_op, void> reset(hashing_state& /*begun_state*/) noexcept(
        nothrow<Defect, ph_reset_op>)
        requires present<Defect, ph_reset_op>
    {
        return done<result_of<Defect, ph_reset_op, void>>();
    }
};

template <defect Defect>
struct ed25519ph_satisfied {
    static constexpr bool value = backend::ed25519ph<ed25519ph_stand_in<Defect>, ed25519_key>;
};

static_assert(backend_stand_in::rejects_every_defect<ed25519ph_satisfied, begin_op, update_op,
                                                     ph_sign_op, ph_verify_op, sign_digest_op,
                                                     verify_digest_op, ph_reset_op>);
static_assert(backend_stand_in::rejects_every_shape<
              ed25519ph_satisfied, ph_key_state_shape, ph_sign_shape, ph_verify_key_shape,
              ph_verify_signature_shape, sign_digest_digest_shape, sign_digest_key_state_shape,
              sign_digest_output_shape, verify_digest_key_shape, verify_digest_digest_shape,
              verify_digest_signature_shape, update_piece_shape>);

// X25519: agreement, over the key capabilities.

inline constexpr int agree_op = curve_op;
inline constexpr int agree_peer_shape = curve_op + 1;
inline constexpr int agree_output_shape = curve_op + 2;

template <defect Defect>
struct x25519_stand_in : key_stand_in<Defect, backend::x25519_key_size> {
    static result_of<Defect, agree_op, result_void> agree(
        state_type const& /*engine_state*/,
        sized_input<Defect, agree_peer_shape, backend::x25519_key_size> /*peer_public_key*/,
        sized_output<Defect, agree_output_shape,
                     backend::x25519_key_size> /*shared_output*/) noexcept(nothrow<Defect,
                                                                                   agree_op>)
        requires present<Defect, agree_op>
    {
        return done<result_of<Defect, agree_op, result_void>>();
    }
};

template <defect Defect>
struct x25519_satisfied {
    using engine = x25519_stand_in<Defect>;
    static constexpr bool value =
        backend::x25519_import<engine> && backend::x25519_generate<engine> &&
        backend::x25519_public<engine> && backend::x25519_export<engine> &&
        backend::x25519_agreement<engine>;
};

static_assert(backend_stand_in::rejects_every_defect<x25519_satisfied, move_op, reset_op, import_op,
                                                     generate_op, public_op, export_op, agree_op>);
static_assert(
    backend_stand_in::rejects_every_shape<x25519_satisfied, import_shape, public_shape,
                                          export_shape, agree_peer_shape, agree_output_shape>);

// P-256: points, ECDSA signing and verifying, ECDH and DER, over the key capabilities.

inline constexpr int valid_point_op = curve_op;
inline constexpr int decompress_op = curve_op + 1;
inline constexpr int p_sign_op = curve_op + 2;
inline constexpr int p_verify_op = curve_op + 3;
inline constexpr int ecdh_op = curve_op + 4;
inline constexpr int to_der_op = curve_op + 5;
inline constexpr int from_der_op = curve_op + 6;
inline constexpr int valid_point_shape = curve_op + 7;
inline constexpr int decompress_x_shape = curve_op + 8;
inline constexpr int decompress_y_shape = curve_op + 9;
inline constexpr int p_sign_digest_shape = curve_op + 10;
inline constexpr int p_sign_output_shape = curve_op + 11;
inline constexpr int p_verify_point_shape = curve_op + 12;
inline constexpr int p_verify_digest_shape = curve_op + 13;
inline constexpr int p_verify_signature_shape = curve_op + 14;
inline constexpr int ecdh_peer_shape = curve_op + 15;
inline constexpr int ecdh_output_shape = curve_op + 16;
inline constexpr int to_der_signature_shape = curve_op + 17;
inline constexpr int to_der_output_shape = curve_op + 18;
inline constexpr int from_der_output_shape = curve_op + 19;
inline constexpr int p_sign_message_op = curve_op + 20;
inline constexpr int p_verify_message_op = curve_op + 21;
inline constexpr int p_sign_message_shape = curve_op + 22;
inline constexpr int p_sign_message_output_shape = curve_op + 23;
inline constexpr int p_verify_message_point_shape = curve_op + 24;
inline constexpr int p_verify_message_shape = curve_op + 25;
inline constexpr int p_verify_message_signature_shape = curve_op + 26;
inline constexpr int decompress_prefix_shape = curve_op + 27;
inline constexpr int from_der_input_shape = curve_op + 28;

template <defect Defect>
struct p256_stand_in : key_stand_in<Defect, backend::p256_point_size> {
    static result_of<Defect, valid_point_op, bool> valid_point(
        sized_input<Defect, valid_point_shape,
                    backend::p256_point_size> /*point_bytes*/) noexcept(nothrow<Defect,
                                                                                valid_point_op>)
        requires present<Defect, valid_point_op>
    {
        return done<result_of<Defect, valid_point_op, bool>>();
    }

    static result_of<Defect, decompress_op, bool> decompress(
        shape_of<Defect, decompress_prefix_shape, std::uint8_t, const_bytes> /*parity_prefix*/,
        sized_input<Defect, decompress_x_shape, backend::p256_element_size> /*x_bytes*/,
        sized_output<Defect, decompress_y_shape,
                     backend::p256_element_size> /*y_output*/) noexcept(nothrow<Defect,
                                                                                decompress_op>)
        requires present<Defect, decompress_op>
    {
        return done<result_of<Defect, decompress_op, bool>>();
    }

    static result_of<Defect, p_sign_op, result_void> sign(
        state_type const& /*engine_state*/,
        sized_input<Defect, p_sign_digest_shape, backend::p256_element_size> /*digest_bytes*/,
        sized_output<Defect, p_sign_output_shape, backend::p256_signature_size>
        /*signature_output*/) noexcept(nothrow<Defect, p_sign_op>)
        requires present<Defect, p_sign_op>
    {
        return done<result_of<Defect, p_sign_op, result_void>>();
    }

    static result_of<Defect, p_verify_op, bool> verify(
        sized_input<Defect, p_verify_point_shape, backend::p256_point_size> /*point_bytes*/,
        sized_input<Defect, p_verify_digest_shape, backend::p256_element_size> /*digest_bytes*/,
        sized_input<Defect, p_verify_signature_shape, backend::p256_signature_size>
        /*signature_bytes*/) noexcept(nothrow<Defect, p_verify_op>)
        requires present<Defect, p_verify_op>
    {
        return done<result_of<Defect, p_verify_op, bool>>();
    }

    static result_of<Defect, ecdh_op, result_void> ecdh_x(
        state_type const& /*engine_state*/,
        sized_input<Defect, ecdh_peer_shape, backend::p256_point_size> /*peer_point*/,
        sized_output<Defect, ecdh_output_shape,
                     backend::p256_element_size> /*shared_output*/) noexcept(nothrow<Defect,
                                                                                     ecdh_op>)
        requires present<Defect, ecdh_op>
    {
        return done<result_of<Defect, ecdh_op, result_void>>();
    }

    static result_of<Defect, to_der_op, std::size_t> to_der(
        sized_input<Defect, to_der_signature_shape, backend::p256_signature_size>
        /*signature_bytes*/,
        sized_output<Defect, to_der_output_shape,
                     backend::p256_der_max_size> /*der_output*/) noexcept(nothrow<Defect,
                                                                                  to_der_op>)
        requires present<Defect, to_der_op>
    {
        return done<result_of<Defect, to_der_op, std::size_t>>();
    }

    static result_of<Defect, from_der_op, bool> from_der(
        dynamic_input<Defect, from_der_input_shape> /*der_bytes*/,
        sized_output<Defect, from_der_output_shape, backend::p256_signature_size>
        /*signature_output*/) noexcept(nothrow<Defect, from_der_op>)
        requires present<Defect, from_der_op>
    {
        return done<result_of<Defect, from_der_op, bool>>();
    }

    static result_of<Defect, p_sign_message_op, result_void> sign_message(
        state_type const& /*engine_state*/,
        dynamic_input<Defect, p_sign_message_shape> /*message_bytes*/,
        sized_output<Defect, p_sign_message_output_shape, backend::p256_signature_size>
        /*signature_output*/) noexcept(nothrow<Defect, p_sign_message_op>)
        requires present<Defect, p_sign_message_op>
    {
        return done<result_of<Defect, p_sign_message_op, result_void>>();
    }

    static result_of<Defect, p_verify_message_op, result_void> verify_message(
        sized_input<Defect, p_verify_message_point_shape, backend::p256_point_size>
        /*point_bytes*/,
        dynamic_input<Defect, p_verify_message_shape> /*message_bytes*/,
        sized_input<Defect, p_verify_message_signature_shape, backend::p256_signature_size>
        /*signature_bytes*/) noexcept(nothrow<Defect, p_verify_message_op>)
        requires present<Defect, p_verify_message_op>
    {
        return done<result_of<Defect, p_verify_message_op, result_void>>();
    }
};

template <defect Defect>
struct p256_satisfied {
    using engine = p256_stand_in<Defect>;
    static constexpr bool value =
        backend::p256_import<engine> && backend::p256_generate<engine> &&
        backend::p256_public<engine> && backend::p256_export<engine> &&
        backend::p256_point<engine> && backend::p256_ecdsa_signing<engine> &&
        backend::p256_ecdsa_verifying<engine> && backend::p256_ecdsa_message_signing<engine> &&
        backend::p256_ecdsa_message_verifying<engine> && backend::p256_ecdh<engine> &&
        backend::ecdsa_der<engine>;
};

static_assert(backend_stand_in::rejects_every_defect<
              p256_satisfied, move_op, reset_op, import_op, generate_op, public_op, export_op,
              valid_point_op, decompress_op, p_sign_op, p_verify_op, ecdh_op, to_der_op,
              from_der_op, p_sign_message_op, p_verify_message_op>);
static_assert(backend_stand_in::rejects_every_shape<
              p256_satisfied, import_shape, public_shape, export_shape, valid_point_shape,
              decompress_x_shape, decompress_y_shape, p_sign_digest_shape, p_sign_output_shape,
              p_verify_point_shape, p_verify_digest_shape, p_verify_signature_shape,
              ecdh_peer_shape, ecdh_output_shape, to_der_signature_shape, to_der_output_shape,
              from_der_output_shape, p_sign_message_shape, p_sign_message_output_shape,
              p_verify_message_point_shape, p_verify_message_shape,
              p_verify_message_signature_shape, decompress_prefix_shape, from_der_input_shape>);

// The opaque key (design D3): without import and export, a key engine still generates, gives its
// public key and is used; it neither imports nor exports. Each of import and export is its own
// capability: an engine that only imports, or only exports, is a valid shape too.

template <class Engine>
inline constexpr bool opaque_p256 =
    backend::p256_generate<Engine> && backend::p256_public<Engine> &&
    backend::p256_ecdsa_signing<Engine> && backend::p256_ecdh<Engine> &&
    !backend::p256_import<Engine> && !backend::p256_export<Engine>;

template <class Engine>
inline constexpr bool opaque_x25519 =
    backend::x25519_generate<Engine> && backend::x25519_public<Engine> &&
    backend::x25519_agreement<Engine> && !backend::x25519_import<Engine> &&
    !backend::x25519_export<Engine>;

/** The opaque P-256 key: generate, public and the uses. */
struct opaque_p256_engine {
    using state = state_type;

    static void move(state_type& /*target_state*/, state_type& /*source_state*/) noexcept {}

    static void reset(state_type& /*engine_state*/) noexcept {}

    static result_void generate(state_type& /*engine_state*/) noexcept { return {}; }

    static result_void public_key(
        state_type const& /*engine_state*/,
        backend_stand_in::fixed_output<backend::p256_point_size> /*public_output*/) noexcept {
        return {};
    }

    static result_void sign(
        state_type const& /*engine_state*/,
        backend_stand_in::fixed_input<backend::p256_element_size> /*digest_bytes*/,
        backend_stand_in::fixed_output<
            backend::p256_signature_size> /*signature_output*/) noexcept {
        return {};
    }

    static result_void ecdh_x(
        state_type const& /*engine_state*/,
        backend_stand_in::fixed_input<backend::p256_point_size> /*peer_point*/,
        backend_stand_in::fixed_output<backend::p256_element_size> /*shared_output*/) noexcept {
        return {};
    }
};

/** The opaque X25519 key: generate, public and agreement. */
struct opaque_x25519_engine {
    using state = state_type;

    static void move(state_type& /*target_state*/, state_type& /*source_state*/) noexcept {}

    static void reset(state_type& /*engine_state*/) noexcept {}

    static result_void generate(state_type& /*engine_state*/) noexcept { return {}; }

    static result_void public_key(
        state_type const& /*engine_state*/,
        backend_stand_in::fixed_output<backend::x25519_key_size> /*public_output*/) noexcept {
        return {};
    }

    static result_void agree(
        state_type const& /*engine_state*/,
        backend_stand_in::fixed_input<backend::x25519_key_size> /*peer_public_key*/,
        backend_stand_in::fixed_output<backend::x25519_key_size> /*shared_output*/) noexcept {
        return {};
    }
};

static_assert(opaque_p256<opaque_p256_engine>);
static_assert(opaque_x25519<opaque_x25519_engine>);
// Import and export are separate capabilities: leaving one out keeps the other.
static_assert(!backend::p256_import<p256_stand_in<without<import_op>>> &&
              backend::p256_export<p256_stand_in<without<import_op>>>);
static_assert(backend::x25519_import<x25519_stand_in<without<export_op>>> &&
              !backend::x25519_export<x25519_stand_in<without<export_op>>>);
// A key engine with no state operations is no key engine, however complete its uses.
static_assert(!backend::p256_ecdsa_signing<p256_stand_in<without<move_op>>>);
static_assert(!backend::p256_ecdsa_message_signing<p256_stand_in<without<move_op>>>);

// P-256's two signing forms (design D4): an engine that hashes inside, as WebCrypto does, has the
// message form alone; BearSSL's has the digest form alone. Each is a capability of its own.

/** A WebCrypto-like opaque P-256 key: it signs and verifies messages, never digests. */
struct message_p256_engine {
    using state = state_type;

    static void move(state_type& /*target_state*/, state_type& /*source_state*/) noexcept {}

    static void reset(state_type& /*engine_state*/) noexcept {}

    static result_void generate(state_type& /*engine_state*/) noexcept { return {}; }

    static result_void sign_message(
        state_type const& /*engine_state*/, const_bytes /*message_bytes*/,
        backend_stand_in::fixed_output<
            backend::p256_signature_size> /*signature_output*/) noexcept {
        return {};
    }

    static result_void verify_message(
        backend_stand_in::fixed_input<backend::p256_point_size> /*point_bytes*/,
        const_bytes /*message_bytes*/,
        backend_stand_in::fixed_input<backend::p256_signature_size> /*signature_bytes*/) noexcept {
        return {};
    }
};

static_assert(backend::p256_ecdsa_message_signing<message_p256_engine> &&
              backend::p256_ecdsa_message_verifying<message_p256_engine>);
static_assert(!backend::p256_ecdsa_signing<message_p256_engine> &&
              !backend::p256_ecdsa_verifying<message_p256_engine>);
// The forms differ by name, not by shape: an engine whose `sign` and `verify` take a view of any
// length satisfies the digest concepts (a 32-byte digest converts to it) and never the message
// ones, which only `sign_message` and `verify_message` satisfy.

/** An engine whose digest-form `sign` and `verify` take a view of any length. */
struct dynamic_digest_p256_engine {
    using state = state_type;

    static void move(state_type& /*target_state*/, state_type& /*source_state*/) noexcept {}

    static void reset(state_type& /*engine_state*/) noexcept {}

    static result_void sign(state_type const& /*engine_state*/, const_bytes /*digest_bytes*/,
                            backend_stand_in::fixed_output<
                                backend::p256_signature_size> /*signature_output*/) noexcept {
        return {};
    }

    static bool verify(
        backend_stand_in::fixed_input<backend::p256_point_size> /*point_bytes*/,
        const_bytes /*digest_bytes*/,
        backend_stand_in::fixed_input<backend::p256_signature_size> /*signature_bytes*/) noexcept {
        return true;
    }
};

static_assert(backend::p256_ecdsa_signing<dynamic_digest_p256_engine> &&
              backend::p256_ecdsa_verifying<dynamic_digest_p256_engine>);
static_assert(!backend::p256_ecdsa_message_signing<dynamic_digest_p256_engine> &&
              !backend::p256_ecdsa_message_verifying<dynamic_digest_p256_engine>);
#ifdef WEBCPP_CRYPTO_HAS_BEARSSL
static_assert(!backend::p256_ecdsa_message_signing<bearssl_p256> &&
              !backend::p256_ecdsa_message_verifying<bearssl_p256>);
#endif

// The entropy source.

inline constexpr int fill_op = first_op;

template <defect Defect>
struct entropy_stand_in {
    static result_of<Defect, fill_op, result_void> fill(
        backend_stand_in::bytes /*output_bytes*/) noexcept(nothrow<Defect, fill_op>)
        requires present<Defect, fill_op>
    {
        return done<result_of<Defect, fill_op, result_void>>();
    }
};

template <defect Defect>
struct entropy_satisfied {
    static constexpr bool value = backend::entropy_source<entropy_stand_in<Defect>>;
};

static_assert(backend_stand_in::rejects_every_defect<entropy_satisfied, fill_op>);

}  // namespace

int main() {
    return 0;
}
