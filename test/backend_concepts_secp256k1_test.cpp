// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// secp256k1's capability concepts of detail::backend (backend-concepts design D4, D8): the key
// pair's, the points', ECDSA's and its signature's forms, Schnorr's, recoverable ECDSA's, ECDH's,
// the tweaks', ElligatorSwift's, MuSig2's and silent payments'.
//
// - libsecp256k1's engines satisfy them: its backend header asserts each after its specialization
//   (design D5), and this test names them again.
// - For each capability a stand-in engine (support/backend_stand_in.hpp) satisfies its concepts
//   when complete and fails them with any one operation missing, not noexcept or of another result,
//   or any one parameter of another shape (a view of another size, a view where the concept passes
//   another, an object of another type, the key state of another engine), every parameter of
//   every operation included.
// - The engines' own guards, which the public functions refuse before them, run on libsecp256k1's
//   engines directly: ECDSA's extra entropy of a size other than 0 or 32, a recovery id above 3,
//   and DER that is no valid signature's.

#include "support/backend_stand_in.hpp"

#include <webcpp/crypto/config.hpp>
#include <webcpp/crypto/detail/backend/keys.hpp>
#include <webcpp/crypto/detail/backend/secp256k1.hpp>

#include <webcpp/crypto/error.hpp>
#include <webcpp/test/exit_status.hpp>

#ifdef WEBCPP_CRYPTO_HAS_SECP256K1
#include <webcpp/crypto/backends/secp256k1.hpp>
#include <webcpp/crypto/curves/secp256k1.hpp>
#endif

#include <boost/core/lightweight_test.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>

namespace backend = webcpp::crypto::detail::backend;
namespace capabilities = webcpp::crypto::detail::backend::secp256k1_capabilities;

namespace {

#ifdef WEBCPP_CRYPTO_HAS_SECP256K1
// libsecp256k1's engines, every concept of each capability.
template <class Capability>
using shipped = webcpp::crypto::detail::secp256k1_engine_of<Capability>;
static_assert(backend::secp256k1_import<shipped<capabilities::key>> &&
              backend::secp256k1_public<shipped<capabilities::key>> &&
              backend::secp256k1_export<shipped<capabilities::key>>);
static_assert(backend::secp256k1_point<shipped<capabilities::point>>);
static_assert(backend::secp256k1_ecdsa_signing<shipped<capabilities::ecdsa>> &&
              backend::secp256k1_ecdsa_verifying<shipped<capabilities::ecdsa>> &&
              backend::secp256k1_ecdsa_forms<shipped<capabilities::ecdsa>>);
static_assert(backend::secp256k1_schnorr_signing<shipped<capabilities::schnorr>> &&
              backend::secp256k1_schnorr_verifying<shipped<capabilities::schnorr>>);
static_assert(backend::secp256k1_recoverable<shipped<capabilities::recoverable>>);
static_assert(backend::secp256k1_ecdh<shipped<capabilities::ecdh>>);
static_assert(backend::secp256k1_tweak<shipped<capabilities::tweak>>);
static_assert(backend::secp256k1_ellswift<shipped<capabilities::ellswift>>);
static_assert(backend::secp256k1_musig<shipped<capabilities::musig>>);
static_assert(backend::secp256k1_silent_payments<shipped<capabilities::silent_payments>>);
// libsecp256k1 draws no key itself: a key pair's generation is the public layer's (task 2.1).
static_assert(!backend::secp256k1_generate<shipped<capabilities::key>>);
#endif

using backend_stand_in::const_bytes;
using backend_stand_in::defect;
using backend_stand_in::done;
using backend_stand_in::first_op;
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

/** A view of any length, or a fixed-extent one under shape `Target`'s defect. */
template <defect Defect, int Target>
using dynamic_input = shape_of<Defect, Target, const_bytes, backend_stand_in::fixed_input<1>>;

/** The stand-ins' point. */
struct point_type {};

/** The stand-ins' x-only key. */
struct xonly_type {};

/** An object of a type no concept takes. */
struct other_type {};

/** The stand-ins' key state, which the use engines name. */
using key_type = state_type;

/** `Right`, or a reference to `other_type` under shape `Target`'s defect. */
template <defect Defect, int Target, class Right>
using typed = shape_of<Defect, Target, Right, other_type const&>;

/** `Right`, or a writable reference to `other_type` under shape `Target`'s defect. */
template <defect Defect, int Target, class Right>
using typed_output = shape_of<Defect, Target, Right, other_type&>;

/** An `int&` output, or a `bool&` one under shape `Target`'s defect. */
template <defect Defect, int Target>
using int_output = shape_of<Defect, Target, int&, bool&>;

// The key pair: import (with its context's size, its check and its start), generate, public (with
// the point and the x-only key) and export.

inline constexpr int import_op = first_op;
inline constexpr int generate_op = first_op + 1;
inline constexpr int public_op = first_op + 2;
inline constexpr int export_op = first_op + 3;
inline constexpr int context_size_op = first_op + 4;
inline constexpr int valid_secret_op = first_op + 5;
inline constexpr int start_op = first_op + 6;
inline constexpr int public_point_op = first_op + 7;
inline constexpr int xonly_key_op = first_op + 8;
inline constexpr int import_shape = first_op + 9;
inline constexpr int public_shape = first_op + 10;
inline constexpr int export_shape = first_op + 11;
inline constexpr int valid_secret_shape = first_op + 12;
inline constexpr int start_storage_shape = first_op + 13;
inline constexpr int start_seed_shape = first_op + 14;
inline constexpr int public_point_shape = first_op + 15;
inline constexpr int xonly_key_shape = first_op + 16;
inline constexpr int parity_shape = first_op + 17;

template <defect Defect>
struct key_stand_in : state_operations<Defect> {
    using point = point_type;
    using xonly_point = xonly_type;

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
        sized_output<
            Defect, public_shape,
            backend::secp256k1_compressed_size> /*public_output*/) noexcept(nothrow<Defect,
                                                                                    public_op>)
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

    static result_of<Defect, context_size_op, std::size_t> context_size() noexcept(
        nothrow<Defect, context_size_op>)
        requires present<Defect, context_size_op>
    {
        return done<result_of<Defect, context_size_op, std::size_t>>();
    }

    static result_of<Defect, valid_secret_op, bool> valid_secret(
        sized_input<Defect, valid_secret_shape,
                    backend::secret_key_size> /*secret_bytes*/) noexcept(nothrow<Defect,
                                                                                 valid_secret_op>)
        requires present<Defect, valid_secret_op>
    {
        return done<result_of<Defect, valid_secret_op, bool>>();
    }

    static result_of<Defect, start_op, result_void> start(
        state_type& /*engine_state*/,
        shape_of<Defect, start_storage_shape, void*, std::uint8_t*> /*context_storage*/,
        sized_input<Defect, start_seed_shape,
                    backend::secret_key_size> /*seed_bytes*/) noexcept(nothrow<Defect, start_op>)
        requires present<Defect, start_op>
    {
        return done<result_of<Defect, start_op, result_void>>();
    }

    static result_of<Defect, public_point_op, void> public_point(
        state_type const& /*engine_state*/,
        typed_output<Defect, public_point_shape,
                     point_type&> /*point_output*/) noexcept(nothrow<Defect, public_point_op>)
        requires present<Defect, public_point_op>
    {
        return done<result_of<Defect, public_point_op, void>>();
    }

    static result_of<Defect, xonly_key_op, void> xonly_key(
        state_type const& /*engine_state*/,
        typed_output<Defect, xonly_key_shape, xonly_type&> /*xonly_output*/,
        int_output<Defect, parity_shape> /*parity_output*/) noexcept(nothrow<Defect, xonly_key_op>)
        requires present<Defect, xonly_key_op>
    {
        return done<result_of<Defect, xonly_key_op, void>>();
    }
};

template <defect Defect>
struct key_satisfied {
    using engine = key_stand_in<Defect>;
    static constexpr bool value =
        backend::secp256k1_import<engine> && backend::secp256k1_generate<engine> &&
        backend::secp256k1_public<engine> && backend::secp256k1_export<engine>;
};

static_assert(backend_stand_in::rejects_every_defect<
              key_satisfied, move_op, reset_op, import_op, generate_op, public_op, export_op,
              context_size_op, valid_secret_op, start_op, public_point_op, xonly_key_op>);
static_assert(
    backend_stand_in::rejects_every_shape<key_satisfied, import_shape, public_shape, export_shape,
                                          valid_secret_shape, start_storage_shape, start_seed_shape,
                                          public_point_shape, xonly_key_shape, parity_shape>);

// An opaque key, the backend's own (design D3): no import and no export, generate and the rest.
static_assert(!backend::secp256k1_import<
              key_stand_in<defect{.target = import_op, .kind = backend_stand_in::flaw::missing}>>);
static_assert(
    backend::secp256k1_generate<
        key_stand_in<defect{.target = import_op, .kind = backend_stand_in::flaw::missing}>> &&
    backend::secp256k1_public<
        key_stand_in<defect{.target = export_op, .kind = backend_stand_in::flaw::missing}>>);

/** The key state of the use engines' stand-ins, or another engine's under shape `Target`'s defect.
 */
template <defect Defect, int Target>
using key_state_input = typed<Defect, Target, key_type const&>;

/** An object of type `Object` as input, or another type's under shape `Target`'s defect. */
template <defect Defect, int Target, class Object>
using object_in = typed<Defect, Target, Object const&>;
/** An object of type `Object` as output, or another type's under shape `Target`'s defect. */
template <defect Defect, int Target, class Object>
using object_out = typed_output<Defect, Target, Object&>;
/** 32 bytes in, or 31 under shape `Target`'s defect. */
template <defect Defect, int Target>
using element_in = sized_input<Defect, Target, backend::secp256k1_element_size>;
/** 32 bytes out, or 31 under shape `Target`'s defect. */
template <defect Defect, int Target>
using element_out = sized_output<Defect, Target, backend::secp256k1_element_size>;
/** Pointers to `Object`s, or to another type under shape `Target`'s defect. */
template <defect Defect, int Target, class Object>
using pointers_in =
    shape_of<Defect, Target, std::span<Object const* const>, std::span<other_type const* const>>;

// The points and x-only keys.

inline constexpr int parse_op = first_op;
inline constexpr int serialize_compressed_op = first_op + 1;
inline constexpr int serialize_uncompressed_op = first_op + 2;
inline constexpr int compare_op = first_op + 3;
inline constexpr int to_xonly_op = first_op + 4;
inline constexpr int parse_xonly_op = first_op + 5;
inline constexpr int serialize_xonly_op = first_op + 6;
inline constexpr int compare_xonly_op = first_op + 7;
inline constexpr int parse_input_shape = first_op + 8;
inline constexpr int parse_output_shape = first_op + 9;
inline constexpr int compressed_point_shape = first_op + 10;
inline constexpr int compressed_shape = first_op + 11;
inline constexpr int uncompressed_point_shape = first_op + 12;
inline constexpr int uncompressed_shape = first_op + 13;
inline constexpr int compare_left_shape = first_op + 14;
inline constexpr int compare_right_shape = first_op + 15;
inline constexpr int to_xonly_point_shape = first_op + 16;
inline constexpr int to_xonly_shape = first_op + 17;
inline constexpr int parse_xonly_input_shape = first_op + 18;
inline constexpr int parse_xonly_output_shape = first_op + 19;
inline constexpr int serialize_xonly_key_shape = first_op + 20;
inline constexpr int serialize_xonly_shape = first_op + 21;
inline constexpr int compare_xonly_left_shape = first_op + 22;
inline constexpr int compare_xonly_right_shape = first_op + 23;

template <defect Defect>
struct point_stand_in {
    using point = point_type;
    using xonly_point = xonly_type;

    static result_of<Defect, parse_op, bool> parse(
        dynamic_input<Defect, parse_input_shape> /*encoded_bytes*/,
        object_out<Defect, parse_output_shape,
                   point_type> /*point_output*/) noexcept(nothrow<Defect, parse_op>)
        requires present<Defect, parse_op>
    {
        return done<result_of<Defect, parse_op, bool>>();
    }

    static result_of<Defect, serialize_compressed_op, void> serialize(
        object_in<Defect, compressed_point_shape, point_type> /*point_value*/,
        sized_output<Defect, compressed_shape, backend::secp256k1_compressed_size>
        /*compressed_output*/) noexcept(nothrow<Defect, serialize_compressed_op>)
        requires present<Defect, serialize_compressed_op>
    {
        return done<result_of<Defect, serialize_compressed_op, void>>();
    }

    static result_of<Defect, serialize_uncompressed_op, void> serialize(
        object_in<Defect, uncompressed_point_shape, point_type> /*point_value*/,
        sized_output<Defect, uncompressed_shape, backend::secp256k1_uncompressed_size>
        /*uncompressed_output*/) noexcept(nothrow<Defect, serialize_uncompressed_op>)
        requires present<Defect, serialize_uncompressed_op>
    {
        return done<result_of<Defect, serialize_uncompressed_op, void>>();
    }

    static result_of<Defect, compare_op, int> compare(
        object_in<Defect, compare_left_shape, point_type> /*left_point*/,
        object_in<Defect, compare_right_shape,
                  point_type> /*right_point*/) noexcept(nothrow<Defect, compare_op>)
        requires present<Defect, compare_op>
    {
        return done<result_of<Defect, compare_op, int>>();
    }

    static result_of<Defect, to_xonly_op, void> to_xonly(
        object_in<Defect, to_xonly_point_shape, point_type> /*point_value*/,
        object_out<Defect, to_xonly_shape,
                   xonly_type> /*xonly_output*/) noexcept(nothrow<Defect, to_xonly_op>)
        requires present<Defect, to_xonly_op>
    {
        return done<result_of<Defect, to_xonly_op, void>>();
    }

    static result_of<Defect, parse_xonly_op, bool> parse_xonly(
        element_in<Defect, parse_xonly_input_shape> /*xonly_bytes*/,
        object_out<Defect, parse_xonly_output_shape,
                   xonly_type> /*xonly_output*/) noexcept(nothrow<Defect, parse_xonly_op>)
        requires present<Defect, parse_xonly_op>
    {
        return done<result_of<Defect, parse_xonly_op, bool>>();
    }

    static result_of<Defect, serialize_xonly_op, void> serialize_xonly(
        object_in<Defect, serialize_xonly_key_shape, xonly_type> /*xonly_value*/,
        element_out<Defect,
                    serialize_xonly_shape> /*xonly_output*/) noexcept(nothrow<Defect,
                                                                              serialize_xonly_op>)
        requires present<Defect, serialize_xonly_op>
    {
        return done<result_of<Defect, serialize_xonly_op, void>>();
    }

    static result_of<Defect, compare_xonly_op, int> compare_xonly(
        object_in<Defect, compare_xonly_left_shape, xonly_type> /*left_key*/,
        object_in<Defect, compare_xonly_right_shape,
                  xonly_type> /*right_key*/) noexcept(nothrow<Defect, compare_xonly_op>)
        requires present<Defect, compare_xonly_op>
    {
        return done<result_of<Defect, compare_xonly_op, int>>();
    }
};

template <defect Defect>
struct point_satisfied {
    static constexpr bool value = backend::secp256k1_point<point_stand_in<Defect>>;
};

static_assert(backend_stand_in::rejects_every_defect<
              point_satisfied, parse_op, serialize_compressed_op, serialize_uncompressed_op,
              compare_op, to_xonly_op, parse_xonly_op, serialize_xonly_op, compare_xonly_op>);
static_assert(backend_stand_in::rejects_every_shape<
              point_satisfied, parse_input_shape, parse_output_shape, compressed_point_shape,
              compressed_shape, uncompressed_point_shape, uncompressed_shape, compare_left_shape,
              compare_right_shape, to_xonly_point_shape, to_xonly_shape, parse_xonly_input_shape,
              parse_xonly_output_shape, serialize_xonly_key_shape, serialize_xonly_shape,
              compare_xonly_left_shape, compare_xonly_right_shape>);

// ECDSA over a digest, and its signature's forms.

inline constexpr int ecdsa_sign_op = first_op;
inline constexpr int ecdsa_verify_op = first_op + 1;
inline constexpr int valid_compact_op = first_op + 2;
inline constexpr int is_low_s_op = first_op + 3;
inline constexpr int low_s_op = first_op + 4;
inline constexpr int to_der_op = first_op + 5;
inline constexpr int from_der_op = first_op + 6;
inline constexpr int sign_key_shape = first_op + 7;
inline constexpr int sign_digest_shape = first_op + 8;
inline constexpr int sign_entropy_shape = first_op + 9;
inline constexpr int sign_output_shape = first_op + 10;
inline constexpr int verify_point_shape = first_op + 11;
inline constexpr int verify_digest_shape = first_op + 12;
inline constexpr int verify_signature_shape = first_op + 13;
inline constexpr int valid_compact_shape = first_op + 14;
inline constexpr int is_low_s_shape = first_op + 15;
inline constexpr int low_s_input_shape = first_op + 16;
inline constexpr int low_s_output_shape = first_op + 17;
inline constexpr int was_high_shape = first_op + 18;
inline constexpr int to_der_input_shape = first_op + 19;
inline constexpr int der_output_shape = first_op + 20;
inline constexpr int der_size_shape = first_op + 21;
inline constexpr int from_der_input_shape = first_op + 22;
inline constexpr int from_der_output_shape = first_op + 23;

/** A compact signature in, or a view of another size under shape `Target`'s defect. */
template <defect Defect, int Target>
using signature_in = sized_input<Defect, Target, backend::secp256k1_signature_size>;
/** A compact signature out, or a view of another size under shape `Target`'s defect. */
template <defect Defect, int Target>
using signature_out = sized_output<Defect, Target, backend::secp256k1_signature_size>;

template <defect Defect>
struct ecdsa_stand_in {
    using key_state = key_type;
    using point = point_type;

    static result_of<Defect, ecdsa_sign_op, result_void> sign(
        key_state_input<Defect, sign_key_shape> /*key_state*/,
        element_in<Defect, sign_digest_shape> /*digest_bytes*/,
        dynamic_input<Defect, sign_entropy_shape> /*extra_entropy*/,
        signature_out<Defect,
                      sign_output_shape> /*signature_output*/) noexcept(nothrow<Defect,
                                                                                ecdsa_sign_op>)
        requires present<Defect, ecdsa_sign_op>
    {
        return done<result_of<Defect, ecdsa_sign_op, result_void>>();
    }

    static result_of<Defect, ecdsa_verify_op, bool> verify(
        object_in<Defect, verify_point_shape, point_type> /*point_value*/,
        element_in<Defect, verify_digest_shape> /*digest_bytes*/,
        signature_in<Defect,
                     verify_signature_shape> /*signature_bytes*/) noexcept(nothrow<Defect,
                                                                                   ecdsa_verify_op>)
        requires present<Defect, ecdsa_verify_op>
    {
        return done<result_of<Defect, ecdsa_verify_op, bool>>();
    }

    static result_of<Defect, valid_compact_op, bool>
    valid_compact(signature_in<Defect, valid_compact_shape> /*signature_bytes*/) noexcept(
        nothrow<Defect, valid_compact_op>)
        requires present<Defect, valid_compact_op>
    {
        return done<result_of<Defect, valid_compact_op, bool>>();
    }

    static result_of<Defect, is_low_s_op, bool>
    is_low_s(signature_in<Defect, is_low_s_shape> /*signature_bytes*/) noexcept(
        nothrow<Defect, is_low_s_op>)
        requires present<Defect, is_low_s_op>
    {
        return done<result_of<Defect, is_low_s_op, bool>>();
    }

    static result_of<Defect, low_s_op, bool> low_s(
        signature_in<Defect, low_s_input_shape> /*signature_bytes*/,
        signature_out<Defect, low_s_output_shape> /*low_output*/,
        shape_of<Defect, was_high_shape, bool&, int&> /*was_high*/) noexcept(nothrow<Defect,
                                                                                     low_s_op>)
        requires present<Defect, low_s_op>
    {
        return done<result_of<Defect, low_s_op, bool>>();
    }

    static result_of<Defect, to_der_op, bool> to_der(
        signature_in<Defect, to_der_input_shape> /*signature_bytes*/,
        sized_output<Defect, der_output_shape, backend::secp256k1_der_max_size> /*der_output*/,
        shape_of<Defect, der_size_shape, std::size_t&,
                 int&> /*der_size*/) noexcept(nothrow<Defect, to_der_op>)
        requires present<Defect, to_der_op>
    {
        return done<result_of<Defect, to_der_op, bool>>();
    }

    static result_of<Defect, from_der_op, bool> from_der(
        dynamic_input<Defect, from_der_input_shape> /*der_bytes*/,
        signature_out<Defect,
                      from_der_output_shape> /*signature_output*/) noexcept(nothrow<Defect,
                                                                                    from_der_op>)
        requires present<Defect, from_der_op>
    {
        return done<result_of<Defect, from_der_op, bool>>();
    }
};

template <defect Defect>
struct ecdsa_satisfied {
    using engine = ecdsa_stand_in<Defect>;
    static constexpr bool value = backend::secp256k1_ecdsa_signing<engine> &&
                                  backend::secp256k1_ecdsa_verifying<engine> &&
                                  backend::secp256k1_ecdsa_forms<engine>;
};

static_assert(backend_stand_in::rejects_every_defect<ecdsa_satisfied, ecdsa_sign_op,
                                                     ecdsa_verify_op, valid_compact_op, is_low_s_op,
                                                     low_s_op, to_der_op, from_der_op>);
static_assert(
    backend_stand_in::rejects_every_shape<
        ecdsa_satisfied, sign_key_shape, sign_digest_shape, sign_entropy_shape, sign_output_shape,
        verify_point_shape, verify_digest_shape, verify_signature_shape, valid_compact_shape,
        is_low_s_shape, low_s_input_shape, low_s_output_shape, was_high_shape, to_der_input_shape,
        der_output_shape, der_size_shape, from_der_input_shape, from_der_output_shape>);

// BIP340's Schnorr.

inline constexpr int schnorr_sign_op = first_op;
inline constexpr int schnorr_verify_op = first_op + 1;
inline constexpr int schnorr_key_shape = first_op + 2;
inline constexpr int schnorr_message_shape = first_op + 3;
inline constexpr int schnorr_auxiliary_shape = first_op + 4;
inline constexpr int schnorr_output_shape = first_op + 5;
inline constexpr int schnorr_xonly_shape = first_op + 6;
inline constexpr int schnorr_verify_message_shape = first_op + 7;
inline constexpr int schnorr_signature_shape = first_op + 8;

template <defect Defect>
struct schnorr_stand_in {
    using key_state = key_type;
    using xonly_point = xonly_type;

    static result_of<Defect, schnorr_sign_op, result_void> sign(
        key_state_input<Defect, schnorr_key_shape> /*key_state*/,
        dynamic_input<Defect, schnorr_message_shape> /*message_bytes*/,
        element_in<Defect, schnorr_auxiliary_shape> /*auxiliary_random*/,
        signature_out<Defect,
                      schnorr_output_shape> /*signature_output*/) noexcept(nothrow<Defect,
                                                                                   schnorr_sign_op>)
        requires present<Defect, schnorr_sign_op>
    {
        return done<result_of<Defect, schnorr_sign_op, result_void>>();
    }

    static result_of<Defect, schnorr_verify_op, bool> verify(
        object_in<Defect, schnorr_xonly_shape, xonly_type> /*xonly_value*/,
        dynamic_input<Defect, schnorr_verify_message_shape> /*message_bytes*/,
        signature_in<
            Defect,
            schnorr_signature_shape> /*signature_bytes*/) noexcept(nothrow<Defect,
                                                                           schnorr_verify_op>)
        requires present<Defect, schnorr_verify_op>
    {
        return done<result_of<Defect, schnorr_verify_op, bool>>();
    }
};

template <defect Defect>
struct schnorr_satisfied {
    using engine = schnorr_stand_in<Defect>;
    static constexpr bool value =
        backend::secp256k1_schnorr_signing<engine> && backend::secp256k1_schnorr_verifying<engine>;
};

static_assert(
    backend_stand_in::rejects_every_defect<schnorr_satisfied, schnorr_sign_op, schnorr_verify_op>);
static_assert(backend_stand_in::rejects_every_shape<
              schnorr_satisfied, schnorr_key_shape, schnorr_message_shape, schnorr_auxiliary_shape,
              schnorr_output_shape, schnorr_xonly_shape, schnorr_verify_message_shape,
              schnorr_signature_shape>);

// Recoverable ECDSA.

inline constexpr int recoverable_sign_op = first_op;
inline constexpr int recover_op = first_op + 1;
inline constexpr int recoverable_key_shape = first_op + 2;
inline constexpr int recoverable_digest_shape = first_op + 3;
inline constexpr int recoverable_output_shape = first_op + 4;
inline constexpr int recover_signature_shape = first_op + 5;
inline constexpr int recover_digest_shape = first_op + 6;
inline constexpr int recover_point_shape = first_op + 7;

template <defect Defect>
struct recoverable_stand_in {
    using key_state = key_type;
    using point = point_type;

    static result_of<Defect, recoverable_sign_op, result_void> sign(
        key_state_input<Defect, recoverable_key_shape> /*key_state*/,
        element_in<Defect, recoverable_digest_shape> /*digest_bytes*/,
        sized_output<Defect, recoverable_output_shape, backend::secp256k1_recoverable_size>
        /*signature_output*/) noexcept(nothrow<Defect, recoverable_sign_op>)
        requires present<Defect, recoverable_sign_op>
    {
        return done<result_of<Defect, recoverable_sign_op, result_void>>();
    }

    static result_of<Defect, recover_op, bool> recover(
        sized_input<Defect, recover_signature_shape, backend::secp256k1_recoverable_size>
        /*signature_bytes*/,
        element_in<Defect, recover_digest_shape> /*digest_bytes*/,
        object_out<Defect, recover_point_shape,
                   point_type> /*point_output*/) noexcept(nothrow<Defect, recover_op>)
        requires present<Defect, recover_op>
    {
        return done<result_of<Defect, recover_op, bool>>();
    }
};

template <defect Defect>
struct recoverable_satisfied {
    static constexpr bool value = backend::secp256k1_recoverable<recoverable_stand_in<Defect>>;
};

static_assert(
    backend_stand_in::rejects_every_defect<recoverable_satisfied, recoverable_sign_op, recover_op>);
static_assert(backend_stand_in::rejects_every_shape<
              recoverable_satisfied, recoverable_key_shape, recoverable_digest_shape,
              recoverable_output_shape, recover_signature_shape, recover_digest_shape,
              recover_point_shape>);

// ECDH in its three forms.

inline constexpr int shared_x_op = first_op;
inline constexpr int shared_hashed_op = first_op + 1;
inline constexpr int shared_point_op = first_op + 2;
inline constexpr int shared_x_key_shape = first_op + 3;
inline constexpr int shared_x_peer_shape = first_op + 4;
inline constexpr int shared_x_shape = first_op + 5;
inline constexpr int shared_hashed_key_shape = first_op + 6;
inline constexpr int shared_hashed_peer_shape = first_op + 7;
inline constexpr int shared_hashed_shape = first_op + 8;
inline constexpr int shared_point_key_shape = first_op + 9;
inline constexpr int shared_point_peer_shape = first_op + 10;
inline constexpr int shared_point_shape = first_op + 11;

template <defect Defect>
struct ecdh_stand_in {
    using key_state = key_type;
    using point = point_type;

    static result_of<Defect, shared_x_op, result_void> shared_x(
        key_state_input<Defect, shared_x_key_shape> /*key_state*/,
        object_in<Defect, shared_x_peer_shape, point_type> /*peer_point*/,
        element_out<Defect, shared_x_shape> /*shared_output*/) noexcept(nothrow<Defect,
                                                                                shared_x_op>)
        requires present<Defect, shared_x_op>
    {
        return done<result_of<Defect, shared_x_op, result_void>>();
    }

    static result_of<Defect, shared_hashed_op, result_void> shared_hashed(
        key_state_input<Defect, shared_hashed_key_shape> /*key_state*/,
        object_in<Defect, shared_hashed_peer_shape, point_type> /*peer_point*/,
        element_out<Defect,
                    shared_hashed_shape> /*shared_output*/) noexcept(nothrow<Defect,
                                                                             shared_hashed_op>)
        requires present<Defect, shared_hashed_op>
    {
        return done<result_of<Defect, shared_hashed_op, result_void>>();
    }

    static result_of<Defect, shared_point_op, result_void> shared_point(
        key_state_input<Defect, shared_point_key_shape> /*key_state*/,
        object_in<Defect, shared_point_peer_shape, point_type> /*peer_point*/,
        sized_output<Defect, shared_point_shape, backend::secp256k1_uncompressed_size>
        /*point_output*/) noexcept(nothrow<Defect, shared_point_op>)
        requires present<Defect, shared_point_op>
    {
        return done<result_of<Defect, shared_point_op, result_void>>();
    }
};

template <defect Defect>
struct ecdh_satisfied {
    static constexpr bool value = backend::secp256k1_ecdh<ecdh_stand_in<Defect>>;
};

static_assert(backend_stand_in::rejects_every_defect<ecdh_satisfied, shared_x_op, shared_hashed_op,
                                                     shared_point_op>);
static_assert(backend_stand_in::rejects_every_shape<
              ecdh_satisfied, shared_x_key_shape, shared_x_peer_shape, shared_x_shape,
              shared_hashed_key_shape, shared_hashed_peer_shape, shared_hashed_shape,
              shared_point_key_shape, shared_point_peer_shape, shared_point_shape>);

// The tweaks and the sum of points.

inline constexpr int secret_add_op = first_op;
inline constexpr int secret_mul_op = first_op + 1;
inline constexpr int secret_negate_op = first_op + 2;
inline constexpr int point_add_op = first_op + 3;
inline constexpr int point_mul_op = first_op + 4;
inline constexpr int point_negate_op = first_op + 5;
inline constexpr int xonly_add_op = first_op + 6;
inline constexpr int xonly_check_op = first_op + 7;
inline constexpr int key_xonly_add_op = first_op + 8;
inline constexpr int combine_op = first_op + 9;
inline constexpr int add_secret_shape = first_op + 10;
inline constexpr int add_tweak_shape = first_op + 11;
inline constexpr int add_output_shape = first_op + 12;
inline constexpr int mul_secret_shape = first_op + 13;
inline constexpr int mul_tweak_shape = first_op + 14;
inline constexpr int mul_output_shape = first_op + 15;
inline constexpr int negate_secret_shape = first_op + 16;
inline constexpr int negate_output_shape = first_op + 17;
inline constexpr int point_add_value_shape = first_op + 18;
inline constexpr int point_add_tweak_shape = first_op + 19;
inline constexpr int point_mul_value_shape = first_op + 20;
inline constexpr int point_mul_tweak_shape = first_op + 21;
inline constexpr int point_negate_value_shape = first_op + 22;
inline constexpr int xonly_add_value_shape = first_op + 23;
inline constexpr int xonly_add_tweak_shape = first_op + 24;
inline constexpr int xonly_add_output_shape = first_op + 25;
inline constexpr int xonly_add_parity_shape = first_op + 26;
inline constexpr int check_value_shape = first_op + 27;
inline constexpr int check_tweak_shape = first_op + 28;
inline constexpr int check_tweaked_shape = first_op + 29;
inline constexpr int check_parity_shape = first_op + 30;
inline constexpr int key_xonly_shape = first_op + 31;
inline constexpr int key_xonly_tweak_shape = first_op + 32;
inline constexpr int combine_pointers_shape = first_op + 33;
inline constexpr int combine_output_shape = first_op + 34;

template <defect Defect>
struct tweak_stand_in {
    using key_state = key_type;
    using point = point_type;
    using xonly_point = xonly_type;

    static result_of<Defect, secret_add_op, result_void> secret_add(
        element_in<Defect, add_secret_shape> /*secret_bytes*/,
        element_in<Defect, add_tweak_shape> /*tweak_bytes*/,
        element_out<Defect, add_output_shape> /*secret_output*/) noexcept(nothrow<Defect,
                                                                                  secret_add_op>)
        requires present<Defect, secret_add_op>
    {
        return done<result_of<Defect, secret_add_op, result_void>>();
    }

    static result_of<Defect, secret_mul_op, result_void> secret_mul(
        element_in<Defect, mul_secret_shape> /*secret_bytes*/,
        element_in<Defect, mul_tweak_shape> /*tweak_bytes*/,
        element_out<Defect, mul_output_shape> /*secret_output*/) noexcept(nothrow<Defect,
                                                                                  secret_mul_op>)
        requires present<Defect, secret_mul_op>
    {
        return done<result_of<Defect, secret_mul_op, result_void>>();
    }

    static result_of<Defect, secret_negate_op, result_void> secret_negate(
        element_in<Defect, negate_secret_shape> /*secret_bytes*/,
        element_out<Defect,
                    negate_output_shape> /*secret_output*/) noexcept(nothrow<Defect,
                                                                             secret_negate_op>)
        requires present<Defect, secret_negate_op>
    {
        return done<result_of<Defect, secret_negate_op, result_void>>();
    }

    static result_of<Defect, point_add_op, bool> point_add(
        object_out<Defect, point_add_value_shape, point_type> /*point_value*/,
        element_in<Defect, point_add_tweak_shape> /*tweak_bytes*/) noexcept(nothrow<Defect,
                                                                                    point_add_op>)
        requires present<Defect, point_add_op>
    {
        return done<result_of<Defect, point_add_op, bool>>();
    }

    static result_of<Defect, point_mul_op, bool> point_mul(
        object_out<Defect, point_mul_value_shape, point_type> /*point_value*/,
        element_in<Defect, point_mul_tweak_shape> /*tweak_bytes*/) noexcept(nothrow<Defect,
                                                                                    point_mul_op>)
        requires present<Defect, point_mul_op>
    {
        return done<result_of<Defect, point_mul_op, bool>>();
    }

    static result_of<Defect, point_negate_op, bool>
    point_negate(object_out<Defect, point_negate_value_shape, point_type> /*point_value*/) noexcept(
        nothrow<Defect, point_negate_op>)
        requires present<Defect, point_negate_op>
    {
        return done<result_of<Defect, point_negate_op, bool>>();
    }

    static result_of<Defect, xonly_add_op, bool> xonly_add(
        object_in<Defect, xonly_add_value_shape, xonly_type> /*xonly_value*/,
        element_in<Defect, xonly_add_tweak_shape> /*tweak_bytes*/,
        object_out<Defect, xonly_add_output_shape, xonly_type> /*xonly_output*/,
        int_output<Defect,
                   xonly_add_parity_shape> /*parity_output*/) noexcept(nothrow<Defect,
                                                                               xonly_add_op>)
        requires present<Defect, xonly_add_op>
    {
        return done<result_of<Defect, xonly_add_op, bool>>();
    }

    static result_of<Defect, xonly_check_op, bool> xonly_check(
        object_in<Defect, check_value_shape, xonly_type> /*xonly_value*/,
        element_in<Defect, check_tweak_shape> /*tweak_bytes*/,
        object_in<Defect, check_tweaked_shape, xonly_type> /*tweaked_value*/,
        shape_of<Defect, check_parity_shape, int,
                 other_type> /*tweaked_parity*/) noexcept(nothrow<Defect, xonly_check_op>)
        requires present<Defect, xonly_check_op>
    {
        return done<result_of<Defect, xonly_check_op, bool>>();
    }

    static result_of<Defect, key_xonly_add_op, bool> key_xonly_add(
        object_out<Defect, key_xonly_shape, key_type> /*key_state*/,
        element_in<Defect,
                   key_xonly_tweak_shape> /*tweak_bytes*/) noexcept(nothrow<Defect,
                                                                            key_xonly_add_op>)
        requires present<Defect, key_xonly_add_op>
    {
        return done<result_of<Defect, key_xonly_add_op, bool>>();
    }

    static result_of<Defect, combine_op, bool> combine(
        pointers_in<Defect, combine_pointers_shape, point_type> /*point_pointers*/,
        object_out<Defect, combine_output_shape,
                   point_type> /*point_output*/) noexcept(nothrow<Defect, combine_op>)
        requires present<Defect, combine_op>
    {
        return done<result_of<Defect, combine_op, bool>>();
    }
};

template <defect Defect>
struct tweak_satisfied {
    static constexpr bool value = backend::secp256k1_tweak<tweak_stand_in<Defect>>;
};

static_assert(
    backend_stand_in::rejects_every_defect<
        tweak_satisfied, secret_add_op, secret_mul_op, secret_negate_op, point_add_op, point_mul_op,
        point_negate_op, xonly_add_op, xonly_check_op, key_xonly_add_op, combine_op>);
static_assert(
    backend_stand_in::rejects_every_shape<
        tweak_satisfied, add_secret_shape, add_tweak_shape, add_output_shape, mul_secret_shape,
        mul_tweak_shape, mul_output_shape, negate_secret_shape, negate_output_shape,
        point_add_value_shape, point_add_tweak_shape, point_mul_value_shape, point_mul_tweak_shape,
        point_negate_value_shape, xonly_add_value_shape, xonly_add_tweak_shape,
        xonly_add_output_shape, xonly_add_parity_shape, check_value_shape, check_tweak_shape,
        check_tweaked_shape, check_parity_shape, key_xonly_shape, key_xonly_tweak_shape,
        combine_pointers_shape, combine_output_shape>);

// ElligatorSwift.

inline constexpr int encode_op = first_op;
inline constexpr int decode_op = first_op + 1;
inline constexpr int create_op = first_op + 2;
inline constexpr int xdh_op = first_op + 3;
inline constexpr int encode_point_shape = first_op + 4;
inline constexpr int encode_randomness_shape = first_op + 5;
inline constexpr int encode_output_shape = first_op + 6;
inline constexpr int decode_input_shape = first_op + 7;
inline constexpr int decode_output_shape = first_op + 8;
inline constexpr int create_key_shape = first_op + 9;
inline constexpr int create_randomness_shape = first_op + 10;
inline constexpr int create_output_shape = first_op + 11;
inline constexpr int xdh_key_shape = first_op + 12;
inline constexpr int xdh_initiator_shape = first_op + 13;
inline constexpr int xdh_responder_shape = first_op + 14;
inline constexpr int xdh_side_shape = first_op + 15;
inline constexpr int xdh_output_shape = first_op + 16;

/** An ElligatorSwift encoding, or a view of another size under shape `Target`'s defect. */
template <defect Defect, int Target>
using encoding_in = sized_input<Defect, Target, backend::secp256k1_ellswift_size>;
/** An ElligatorSwift encoding out, or a view of another size under shape `Target`'s defect. */
template <defect Defect, int Target>
using encoding_out = sized_output<Defect, Target, backend::secp256k1_ellswift_size>;

template <defect Defect>
struct ellswift_stand_in {
    using key_state = key_type;
    using point = point_type;

    static result_of<Defect, encode_op, void> encode(
        object_in<Defect, encode_point_shape, point_type> /*point_value*/,
        element_in<Defect, encode_randomness_shape> /*randomness_bytes*/,
        encoding_out<Defect, encode_output_shape> /*encoding_output*/) noexcept(nothrow<Defect,
                                                                                        encode_op>)
        requires present<Defect, encode_op>
    {
        return done<result_of<Defect, encode_op, void>>();
    }

    static result_of<Defect, decode_op, void> decode(
        encoding_in<Defect, decode_input_shape> /*encoding_bytes*/,
        object_out<Defect, decode_output_shape,
                   point_type> /*point_output*/) noexcept(nothrow<Defect, decode_op>)
        requires present<Defect, decode_op>
    {
        return done<result_of<Defect, decode_op, void>>();
    }

    static result_of<Defect, create_op, result_void> create(
        key_state_input<Defect, create_key_shape> /*key_state*/,
        element_in<Defect, create_randomness_shape> /*randomness_bytes*/,
        encoding_out<Defect, create_output_shape> /*encoding_output*/) noexcept(nothrow<Defect,
                                                                                        create_op>)
        requires present<Defect, create_op>
    {
        return done<result_of<Defect, create_op, result_void>>();
    }

    static result_of<Defect, xdh_op, result_void> xdh(
        key_state_input<Defect, xdh_key_shape> /*key_state*/,
        encoding_in<Defect, xdh_initiator_shape> /*initiator_encoding*/,
        encoding_in<Defect, xdh_responder_shape> /*responder_encoding*/,
        shape_of<Defect, xdh_side_shape, bool, other_type> /*responder_side*/,
        element_out<Defect, xdh_output_shape> /*shared_output*/) noexcept(nothrow<Defect, xdh_op>)
        requires present<Defect, xdh_op>
    {
        return done<result_of<Defect, xdh_op, result_void>>();
    }
};

template <defect Defect>
struct ellswift_satisfied {
    static constexpr bool value = backend::secp256k1_ellswift<ellswift_stand_in<Defect>>;
};

static_assert(backend_stand_in::rejects_every_defect<ellswift_satisfied, encode_op, decode_op,
                                                     create_op, xdh_op>);
static_assert(backend_stand_in::rejects_every_shape<
              ellswift_satisfied, encode_point_shape, encode_randomness_shape, encode_output_shape,
              decode_input_shape, decode_output_shape, create_key_shape, create_randomness_shape,
              create_output_shape, xdh_key_shape, xdh_initiator_shape, xdh_responder_shape,
              xdh_side_shape, xdh_output_shape>);

// MuSig2.

/** The MuSig2 stand-in's objects. */
struct key_cache_type {};

struct public_nonce_type {};

struct aggregate_nonce_type {};

struct session_type {};

struct partial_signature_type {};

struct secret_nonce_type {};

inline constexpr int key_aggregate_op = first_op;
inline constexpr int aggregate_point_op = first_op + 1;
inline constexpr int musig_tweak_add_op = first_op + 2;
inline constexpr int musig_tweak_xonly_add_op = first_op + 3;
inline constexpr int nonce_generate_op = first_op + 4;
inline constexpr int nonce_aggregate_op = first_op + 5;
inline constexpr int nonce_process_op = first_op + 6;
inline constexpr int partial_sign_op = first_op + 7;
inline constexpr int partial_verify_op = first_op + 8;
inline constexpr int partial_aggregate_op = first_op + 9;
inline constexpr int parse_public_op = first_op + 10;
inline constexpr int serialize_public_op = first_op + 11;
inline constexpr int parse_aggregate_op = first_op + 12;
inline constexpr int serialize_aggregate_op = first_op + 13;
inline constexpr int parse_partial_op = first_op + 14;
inline constexpr int serialize_partial_op = first_op + 15;
inline constexpr int key_pointers_shape = first_op + 16;
inline constexpr int cache_output_shape = first_op + 17;
inline constexpr int aggregate_cache_shape = first_op + 18;
inline constexpr int aggregate_point_shape = first_op + 19;
inline constexpr int tweak_add_cache_shape = first_op + 20;
inline constexpr int tweak_add_shape = first_op + 21;
inline constexpr int tweak_xonly_cache_shape = first_op + 22;
inline constexpr int tweak_xonly_shape = first_op + 23;
inline constexpr int nonce_key_shape = first_op + 24;
inline constexpr int nonce_random_shape = first_op + 25;
inline constexpr int nonce_message_shape = first_op + 26;
inline constexpr int nonce_cache_shape = first_op + 27;
inline constexpr int nonce_extra_shape = first_op + 28;
inline constexpr int nonce_secret_shape = first_op + 29;
inline constexpr int nonce_public_shape = first_op + 30;
inline constexpr int nonce_pointers_shape = first_op + 31;
inline constexpr int nonce_aggregate_output_shape = first_op + 32;
inline constexpr int process_aggregate_shape = first_op + 33;
inline constexpr int process_message_shape = first_op + 34;
inline constexpr int process_cache_shape = first_op + 35;
inline constexpr int process_session_shape = first_op + 36;
inline constexpr int partial_sign_key_shape = first_op + 37;
inline constexpr int partial_sign_nonce_shape = first_op + 38;
inline constexpr int partial_sign_cache_shape = first_op + 39;
inline constexpr int partial_sign_session_shape = first_op + 40;
inline constexpr int partial_sign_output_shape = first_op + 41;
inline constexpr int partial_verify_partial_shape = first_op + 42;
inline constexpr int partial_verify_nonce_shape = first_op + 43;
inline constexpr int partial_verify_point_shape = first_op + 44;
inline constexpr int partial_verify_cache_shape = first_op + 45;
inline constexpr int partial_verify_session_shape = first_op + 46;
inline constexpr int partial_aggregate_session_shape = first_op + 47;
inline constexpr int partial_pointers_shape = first_op + 48;
inline constexpr int partial_aggregate_output_shape = first_op + 49;
inline constexpr int parse_public_input_shape = first_op + 50;
inline constexpr int parse_public_output_shape = first_op + 51;
inline constexpr int serialize_public_value_shape = first_op + 52;
inline constexpr int serialize_public_output_shape = first_op + 53;
inline constexpr int parse_aggregate_input_shape = first_op + 54;
inline constexpr int parse_aggregate_output_shape = first_op + 55;
inline constexpr int serialize_aggregate_value_shape = first_op + 56;
inline constexpr int serialize_aggregate_output_shape = first_op + 57;
inline constexpr int parse_partial_input_shape = first_op + 58;
inline constexpr int parse_partial_output_shape = first_op + 59;
inline constexpr int serialize_partial_value_shape = first_op + 60;
inline constexpr int serialize_partial_output_shape = first_op + 61;

/** A MuSig2 nonce's bytes, or a view of another size under shape `Target`'s defect. */
template <defect Defect, int Target>
using nonce_in = sized_input<Defect, Target, backend::secp256k1_musig_nonce_size>;
/** A MuSig2 nonce's bytes out, or a view of another size under shape `Target`'s defect. */
template <defect Defect, int Target>
using nonce_out = sized_output<Defect, Target, backend::secp256k1_musig_nonce_size>;

template <defect Defect>
struct musig_stand_in {
    using key_state = key_type;
    using point = point_type;
    using key_cache = key_cache_type;
    using public_nonce = public_nonce_type;
    using aggregate_nonce = aggregate_nonce_type;
    using session = session_type;
    using partial_signature = partial_signature_type;
    using secret_nonce = secret_nonce_type;

    static result_of<Defect, key_aggregate_op, bool> key_aggregate(
        pointers_in<Defect, key_pointers_shape, point_type> /*point_pointers*/,
        object_out<Defect, cache_output_shape,
                   key_cache_type> /*cache_output*/) noexcept(nothrow<Defect, key_aggregate_op>)
        requires present<Defect, key_aggregate_op>
    {
        return done<result_of<Defect, key_aggregate_op, bool>>();
    }

    static result_of<Defect, aggregate_point_op, void> aggregate_point(
        object_in<Defect, aggregate_cache_shape, key_cache_type> /*cache_value*/,
        object_out<Defect, aggregate_point_shape,
                   point_type> /*point_output*/) noexcept(nothrow<Defect, aggregate_point_op>)
        requires present<Defect, aggregate_point_op>
    {
        return done<result_of<Defect, aggregate_point_op, void>>();
    }

    static result_of<Defect, musig_tweak_add_op, bool> tweak_add(
        object_out<Defect, tweak_add_cache_shape, key_cache_type> /*cache_value*/,
        element_in<Defect, tweak_add_shape> /*tweak_bytes*/) noexcept(nothrow<Defect,
                                                                              musig_tweak_add_op>)
        requires present<Defect, musig_tweak_add_op>
    {
        return done<result_of<Defect, musig_tweak_add_op, bool>>();
    }

    static result_of<Defect, musig_tweak_xonly_add_op, bool> tweak_xonly_add(
        object_out<Defect, tweak_xonly_cache_shape, key_cache_type> /*cache_value*/,
        element_in<Defect,
                   tweak_xonly_shape> /*tweak_bytes*/) noexcept(nothrow<Defect,
                                                                        musig_tweak_xonly_add_op>)
        requires present<Defect, musig_tweak_xonly_add_op>
    {
        return done<result_of<Defect, musig_tweak_xonly_add_op, bool>>();
    }

    static result_of<Defect, nonce_generate_op, result_void> nonce_generate(
        key_state_input<Defect, nonce_key_shape> /*key_state*/,
        element_out<Defect, nonce_random_shape> /*session_random*/,
        dynamic_input<Defect, nonce_message_shape> /*message_bytes*/,
        object_in<Defect, nonce_cache_shape, key_cache_type> /*cache_value*/,
        dynamic_input<Defect, nonce_extra_shape> /*extra_input*/,
        object_out<Defect, nonce_secret_shape, secret_nonce_type> /*secret_output*/,
        object_out<Defect, nonce_public_shape,
                   public_nonce_type> /*public_output*/) noexcept(nothrow<Defect,
                                                                          nonce_generate_op>)
        requires present<Defect, nonce_generate_op>
    {
        return done<result_of<Defect, nonce_generate_op, result_void>>();
    }

    static result_of<Defect, nonce_aggregate_op, bool> nonce_aggregate(
        pointers_in<Defect, nonce_pointers_shape, public_nonce_type> /*nonce_pointers*/,
        object_out<Defect, nonce_aggregate_output_shape, aggregate_nonce_type>
        /*aggregate_output*/) noexcept(nothrow<Defect, nonce_aggregate_op>)
        requires present<Defect, nonce_aggregate_op>
    {
        return done<result_of<Defect, nonce_aggregate_op, bool>>();
    }

    static result_of<Defect, nonce_process_op, bool> nonce_process(
        object_in<Defect, process_aggregate_shape, aggregate_nonce_type> /*aggregate_value*/,
        element_in<Defect, process_message_shape> /*message_bytes*/,
        object_in<Defect, process_cache_shape, key_cache_type> /*cache_value*/,
        object_out<Defect, process_session_shape,
                   session_type> /*session_output*/) noexcept(nothrow<Defect, nonce_process_op>)
        requires present<Defect, nonce_process_op>
    {
        return done<result_of<Defect, nonce_process_op, bool>>();
    }

    static result_of<Defect, partial_sign_op, result_void> partial_sign(
        key_state_input<Defect, partial_sign_key_shape> /*key_state*/,
        object_out<Defect, partial_sign_nonce_shape, secret_nonce_type> /*secret_value*/,
        object_in<Defect, partial_sign_cache_shape, key_cache_type> /*cache_value*/,
        object_in<Defect, partial_sign_session_shape, session_type> /*session_value*/,
        object_out<Defect, partial_sign_output_shape, partial_signature_type>
        /*partial_output*/) noexcept(nothrow<Defect, partial_sign_op>)
        requires present<Defect, partial_sign_op>
    {
        return done<result_of<Defect, partial_sign_op, result_void>>();
    }

    static result_of<Defect, partial_verify_op, bool> partial_verify(
        object_in<Defect, partial_verify_partial_shape, partial_signature_type> /*partial_value*/,
        object_in<Defect, partial_verify_nonce_shape, public_nonce_type> /*public_value*/,
        object_in<Defect, partial_verify_point_shape, point_type> /*point_value*/,
        object_in<Defect, partial_verify_cache_shape, key_cache_type> /*cache_value*/,
        object_in<Defect, partial_verify_session_shape,
                  session_type> /*session_value*/) noexcept(nothrow<Defect, partial_verify_op>)
        requires present<Defect, partial_verify_op>
    {
        return done<result_of<Defect, partial_verify_op, bool>>();
    }

    static result_of<Defect, partial_aggregate_op, bool> partial_aggregate(
        object_in<Defect, partial_aggregate_session_shape, session_type> /*session_value*/,
        pointers_in<Defect, partial_pointers_shape, partial_signature_type> /*partial_pointers*/,
        signature_out<
            Defect,
            partial_aggregate_output_shape> /*signature_output*/) noexcept(nothrow<Defect,
                                                                                   partial_aggregate_op>)
        requires present<Defect, partial_aggregate_op>
    {
        return done<result_of<Defect, partial_aggregate_op, bool>>();
    }

    static result_of<Defect, parse_public_op, bool> parse(
        nonce_in<Defect, parse_public_input_shape> /*nonce_bytes*/,
        object_out<Defect, parse_public_output_shape,
                   public_nonce_type> /*public_output*/) noexcept(nothrow<Defect, parse_public_op>)
        requires present<Defect, parse_public_op>
    {
        return done<result_of<Defect, parse_public_op, bool>>();
    }

    static result_of<Defect, serialize_public_op, void> serialize(
        object_in<Defect, serialize_public_value_shape, public_nonce_type> /*public_value*/,
        nonce_out<
            Defect,
            serialize_public_output_shape> /*nonce_output*/) noexcept(nothrow<Defect,
                                                                              serialize_public_op>)
        requires present<Defect, serialize_public_op>
    {
        return done<result_of<Defect, serialize_public_op, void>>();
    }

    static result_of<Defect, parse_aggregate_op, bool> parse(
        nonce_in<Defect, parse_aggregate_input_shape> /*nonce_bytes*/,
        object_out<Defect, parse_aggregate_output_shape, aggregate_nonce_type>
        /*aggregate_output*/) noexcept(nothrow<Defect, parse_aggregate_op>)
        requires present<Defect, parse_aggregate_op>
    {
        return done<result_of<Defect, parse_aggregate_op, bool>>();
    }

    static result_of<Defect, serialize_aggregate_op, void> serialize(
        object_in<Defect, serialize_aggregate_value_shape, aggregate_nonce_type>
        /*aggregate_value*/,
        nonce_out<
            Defect,
            serialize_aggregate_output_shape> /*nonce_output*/) noexcept(nothrow<Defect,
                                                                                 serialize_aggregate_op>)
        requires present<Defect, serialize_aggregate_op>
    {
        return done<result_of<Defect, serialize_aggregate_op, void>>();
    }

    static result_of<Defect, parse_partial_op, bool> parse(
        element_in<Defect, parse_partial_input_shape> /*signature_bytes*/,
        object_out<Defect, parse_partial_output_shape, partial_signature_type>
        /*partial_output*/) noexcept(nothrow<Defect, parse_partial_op>)
        requires present<Defect, parse_partial_op>
    {
        return done<result_of<Defect, parse_partial_op, bool>>();
    }

    static result_of<Defect, serialize_partial_op, void> serialize(
        object_in<Defect, serialize_partial_value_shape, partial_signature_type>
        /*partial_value*/,
        element_out<
            Defect,
            serialize_partial_output_shape> /*signature_output*/) noexcept(nothrow<Defect,
                                                                                   serialize_partial_op>)
        requires present<Defect, serialize_partial_op>
    {
        return done<result_of<Defect, serialize_partial_op, void>>();
    }
};

template <defect Defect>
struct musig_satisfied {
    static constexpr bool value = backend::secp256k1_musig<musig_stand_in<Defect>>;
};

static_assert(backend_stand_in::rejects_every_defect<
              musig_satisfied, key_aggregate_op, aggregate_point_op, musig_tweak_add_op,
              musig_tweak_xonly_add_op, nonce_generate_op, nonce_aggregate_op, nonce_process_op,
              partial_sign_op, partial_verify_op, partial_aggregate_op, parse_public_op,
              serialize_public_op, parse_aggregate_op, serialize_aggregate_op, parse_partial_op,
              serialize_partial_op>);
static_assert(
    backend_stand_in::rejects_every_shape<
        musig_satisfied, key_pointers_shape, cache_output_shape, aggregate_cache_shape,
        aggregate_point_shape, tweak_add_cache_shape, tweak_add_shape, tweak_xonly_cache_shape,
        tweak_xonly_shape, nonce_key_shape, nonce_random_shape, nonce_message_shape,
        nonce_cache_shape, nonce_extra_shape, nonce_secret_shape, nonce_public_shape,
        nonce_pointers_shape, nonce_aggregate_output_shape, process_aggregate_shape,
        process_message_shape, process_cache_shape, process_session_shape, partial_sign_key_shape,
        partial_sign_nonce_shape, partial_sign_cache_shape, partial_sign_session_shape,
        partial_sign_output_shape, partial_verify_partial_shape, partial_verify_nonce_shape,
        partial_verify_point_shape, partial_verify_cache_shape, partial_verify_session_shape,
        partial_aggregate_session_shape, partial_pointers_shape, partial_aggregate_output_shape,
        parse_public_input_shape, parse_public_output_shape, serialize_public_value_shape,
        serialize_public_output_shape, parse_aggregate_input_shape, parse_aggregate_output_shape,
        serialize_aggregate_value_shape, serialize_aggregate_output_shape,
        parse_partial_input_shape, parse_partial_output_shape, serialize_partial_value_shape,
        serialize_partial_output_shape>);

// Silent payments.

/** The silent payments stand-in's objects. */
struct recipient_type {};

struct summary_type {};

struct found_output_type {};

struct label_lookup_type {};

using key_handle_type = int const*;

inline constexpr int key_handle_of_op = first_op;
inline constexpr int make_recipient_op = first_op + 1;
inline constexpr int create_outputs_op = first_op + 2;
inline constexpr int over_group_limit_op = first_op + 3;
inline constexpr int create_label_op = first_op + 4;
inline constexpr int labeled_spend_key_op = first_op + 5;
inline constexpr int make_summary_op = first_op + 6;
inline constexpr int scan_op = first_op + 7;
inline constexpr int found_output_key_op = first_op + 8;
inline constexpr int found_tweak_op = first_op + 9;
inline constexpr int found_label_op = first_op + 10;
inline constexpr int handle_key_shape = first_op + 11;
inline constexpr int recipient_scan_shape = first_op + 12;
inline constexpr int recipient_spend_shape = first_op + 13;
inline constexpr int recipient_index_shape = first_op + 14;
inline constexpr int recipient_output_shape = first_op + 15;
inline constexpr int outputs_key_shape = first_op + 16;
inline constexpr int outputs_shape = first_op + 17;
inline constexpr int recipients_shape = first_op + 18;
inline constexpr int outpoint_shape = first_op + 19;
inline constexpr int handles_shape = first_op + 20;
inline constexpr int secrets_shape = first_op + 21;
inline constexpr int limit_recipients_shape = first_op + 22;
inline constexpr int label_key_shape = first_op + 23;
inline constexpr int label_number_shape = first_op + 24;
inline constexpr int label_output_shape = first_op + 25;
inline constexpr int label_tweak_shape = first_op + 26;
inline constexpr int labeled_spend_shape = first_op + 27;
inline constexpr int label_input_shape = first_op + 28;
inline constexpr int labeled_output_shape = first_op + 29;
inline constexpr int summary_outpoint_shape = first_op + 30;
inline constexpr int summary_xonly_shape = first_op + 31;
inline constexpr int summary_points_shape = first_op + 32;
inline constexpr int summary_output_shape = first_op + 33;
inline constexpr int scan_key_shape = first_op + 34;
inline constexpr int scan_summary_shape = first_op + 35;
inline constexpr int scan_spend_shape = first_op + 36;
inline constexpr int scan_outputs_shape = first_op + 37;
inline constexpr int found_pointers_shape = first_op + 38;
inline constexpr int found_count_shape = first_op + 39;
inline constexpr int lookup_shape = first_op + 40;
inline constexpr int found_key_value_shape = first_op + 41;
inline constexpr int found_key_shape = first_op + 42;
inline constexpr int found_tweak_value_shape = first_op + 43;
inline constexpr int found_label_value_shape = first_op + 44;
inline constexpr int found_label_shape = first_op + 45;

/** A compressed point's bytes out, or a view of another size under shape `Target`'s defect. */
template <defect Defect, int Target>
using compressed_out = sized_output<Defect, Target, backend::secp256k1_compressed_size>;

template <defect Defect>
struct silent_payments_stand_in {
    using key_state = key_type;
    using point = point_type;
    using xonly_point = xonly_type;
    using recipient = recipient_type;
    using summary = summary_type;
    using found_output = found_output_type;
    using key_handle = key_handle_type;
    using label_lookup = label_lookup_type;

    static result_of<Defect, key_handle_of_op, key_handle_type>
    key_handle_of(key_state_input<Defect, handle_key_shape> /*key_state*/) noexcept(
        nothrow<Defect, key_handle_of_op>)
        requires present<Defect, key_handle_of_op>
    {
        return done<result_of<Defect, key_handle_of_op, key_handle_type>>();
    }

    static result_of<Defect, make_recipient_op, void> make_recipient(
        object_in<Defect, recipient_scan_shape, point_type> /*scan_point*/,
        object_in<Defect, recipient_spend_shape, point_type> /*spend_point*/,
        shape_of<Defect, recipient_index_shape, std::size_t, other_type> /*recipient_index*/,
        object_out<Defect, recipient_output_shape,
                   recipient_type> /*recipient_output*/) noexcept(nothrow<Defect,
                                                                          make_recipient_op>)
        requires present<Defect, make_recipient_op>
    {
        return done<result_of<Defect, make_recipient_op, void>>();
    }

    static result_of<Defect, create_outputs_op, bool> create_outputs(
        key_state_input<Defect, outputs_key_shape> /*first_input*/,
        shape_of<Defect, outputs_shape, std::span<xonly_type*>, std::span<other_type*>>
        /*output_pointers*/,
        shape_of<Defect, recipients_shape, std::span<recipient_type const*>,
                 std::span<other_type const*>> /*recipient_pointers*/,
        sized_input<Defect, outpoint_shape, backend::secp256k1_outpoint_size> /*outpoint_bytes*/,
        shape_of<Defect, handles_shape, std::span<key_handle_type const>,
                 std::span<other_type const>> /*taproot_handles*/,
        shape_of<
            Defect, secrets_shape, std::span<std::uint8_t const* const>,
            std::span<
                other_type const* const>> /*plain_secrets*/) noexcept(nothrow<Defect,
                                                                              create_outputs_op>)
        requires present<Defect, create_outputs_op>
    {
        return done<result_of<Defect, create_outputs_op, bool>>();
    }

    static result_of<Defect, over_group_limit_op, bool> over_group_limit(
        shape_of<
            Defect, limit_recipients_shape, std::span<recipient_type const*>,
            std::span<
                other_type const*>> /*recipient_pointers*/) noexcept(nothrow<Defect,
                                                                             over_group_limit_op>)
        requires present<Defect, over_group_limit_op>
    {
        return done<result_of<Defect, over_group_limit_op, bool>>();
    }

    static result_of<Defect, create_label_op, result_void> create_label(
        key_state_input<Defect, label_key_shape> /*key_state*/,
        shape_of<Defect, label_number_shape, std::uint32_t, other_type> /*label_number*/,
        compressed_out<Defect, label_output_shape> /*label_output*/,
        element_out<Defect, label_tweak_shape> /*tweak_output*/) noexcept(nothrow<Defect,
                                                                                  create_label_op>)
        requires present<Defect, create_label_op>
    {
        return done<result_of<Defect, create_label_op, result_void>>();
    }

    static result_of<Defect, labeled_spend_key_op, result_void> labeled_spend_key(
        object_in<Defect, labeled_spend_shape, point_type> /*spend_point*/,
        sized_input<Defect, label_input_shape, backend::secp256k1_compressed_size>
        /*label_bytes*/,
        object_out<Defect, labeled_output_shape,
                   point_type> /*point_output*/) noexcept(nothrow<Defect, labeled_spend_key_op>)
        requires present<Defect, labeled_spend_key_op>
    {
        return done<result_of<Defect, labeled_spend_key_op, result_void>>();
    }

    static result_of<Defect, make_summary_op, bool> make_summary(
        sized_input<Defect, summary_outpoint_shape, backend::secp256k1_outpoint_size>
        /*outpoint_bytes*/,
        pointers_in<Defect, summary_xonly_shape, xonly_type> /*xonly_pointers*/,
        pointers_in<Defect, summary_points_shape, point_type> /*point_pointers*/,
        object_out<Defect, summary_output_shape,
                   summary_type> /*summary_output*/) noexcept(nothrow<Defect, make_summary_op>)
        requires present<Defect, make_summary_op>
    {
        return done<result_of<Defect, make_summary_op, bool>>();
    }

    static result_of<Defect, scan_op, result_void> scan(
        key_state_input<Defect, scan_key_shape> /*key_state*/,
        object_in<Defect, scan_summary_shape, summary_type> /*summary_value*/,
        object_in<Defect, scan_spend_shape, point_type> /*spend_point*/,
        pointers_in<Defect, scan_outputs_shape, xonly_type> /*output_pointers*/,
        shape_of<Defect, found_pointers_shape, std::span<found_output_type*>,
                 std::span<other_type*>> /*found_pointers*/,
        shape_of<Defect, found_count_shape, std::uint32_t&, bool&> /*found_count*/,
        shape_of<Defect, lookup_shape, label_lookup_type const*, other_type const*>
        /*lookup_context*/) noexcept(nothrow<Defect, scan_op>)
        requires present<Defect, scan_op>
    {
        return done<result_of<Defect, scan_op, result_void>>();
    }

    static result_of<Defect, found_output_key_op, void> found_output_key(
        object_in<Defect, found_key_value_shape, found_output_type> /*found_value*/,
        element_out<Defect, found_key_shape> /*key_output*/) noexcept(nothrow<Defect,
                                                                              found_output_key_op>)
        requires present<Defect, found_output_key_op>
    {
        return done<result_of<Defect, found_output_key_op, void>>();
    }

    static result_of<Defect, found_tweak_op,
                     backend_stand_in::fixed_input<backend::secp256k1_element_size>>
    found_tweak(
        object_in<Defect, found_tweak_value_shape,
                  found_output_type> /*found_value*/) noexcept(nothrow<Defect, found_tweak_op>)
        requires present<Defect, found_tweak_op>
    {
        return done<result_of<Defect, found_tweak_op,
                              backend_stand_in::fixed_input<backend::secp256k1_element_size>>>();
    }

    static result_of<Defect, found_label_op, bool> found_label(
        object_in<Defect, found_label_value_shape, found_output_type> /*found_value*/,
        compressed_out<
            Defect, found_label_shape> /*label_output*/) noexcept(nothrow<Defect, found_label_op>)
        requires present<Defect, found_label_op>
    {
        return done<result_of<Defect, found_label_op, bool>>();
    }
};

template <defect Defect>
struct silent_payments_satisfied {
    static constexpr bool value =
        backend::secp256k1_silent_payments<silent_payments_stand_in<Defect>>;
};

static_assert(backend_stand_in::rejects_every_defect<
              silent_payments_satisfied, key_handle_of_op, make_recipient_op, create_outputs_op,
              over_group_limit_op, create_label_op, labeled_spend_key_op, make_summary_op, scan_op,
              found_output_key_op, found_tweak_op, found_label_op>);
static_assert(
    backend_stand_in::rejects_every_shape<
        silent_payments_satisfied, handle_key_shape, recipient_scan_shape, recipient_spend_shape,
        recipient_index_shape, recipient_output_shape, outputs_key_shape, outputs_shape,
        recipients_shape, outpoint_shape, handles_shape, secrets_shape, limit_recipients_shape,
        label_key_shape, label_number_shape, label_output_shape, label_tweak_shape,
        labeled_spend_shape, label_input_shape, labeled_output_shape, summary_outpoint_shape,
        summary_xonly_shape, summary_points_shape, summary_output_shape, scan_key_shape,
        scan_summary_shape, scan_spend_shape, scan_outputs_shape, found_pointers_shape,
        found_count_shape, lookup_shape, found_key_value_shape, found_key_shape,
        found_tweak_value_shape, found_label_value_shape, found_label_shape>);

#ifdef WEBCPP_CRYPTO_HAS_SECP256K1
// The engines' own guards, which the public functions never reach (review 2.2 M2): their
// refusals run here on libsecp256k1's engines directly.

using ecdsa_engine = shipped<capabilities::ecdsa>;
using recoverable_engine = shipped<capabilities::recoverable>;

/** A key pair of the secret key 1. */
webcpp::crypto::curves::secp256k1::keypair key_of_one() {
    std::array<std::uint8_t, 32> secret_bytes{};
    secret_bytes.back() = 1;
    return webcpp::crypto::curves::secp256k1::keypair::from_secret(secret_bytes).value();
}

void extra_entropy_sizes() {
    auto const key_pair = key_of_one();
    auto const& key_state = webcpp::crypto::detail::secp256k1_access::key_state(key_pair);
    std::array<std::uint8_t, 32> const digest_bytes{1, 2, 3};
    std::array<std::uint8_t, 64> signature_bytes{};
    std::array<std::uint8_t, 32> const entropy_bytes{7};
    BOOST_TEST(ecdsa_engine::sign(key_state, digest_bytes, {}, signature_bytes).has_value());
    BOOST_TEST(
        ecdsa_engine::sign(key_state, digest_bytes, entropy_bytes, signature_bytes).has_value());
    // libsecp256k1 reads 32 bytes of extra entropy: another size is refused before it.
    for (std::size_t const size : {std::size_t{1}, std::size_t{31}}) {
        BOOST_TEST(ecdsa_engine::sign(key_state, digest_bytes,
                                      std::span<std::uint8_t const>(entropy_bytes).first(size),
                                      signature_bytes)
                       .error() == webcpp::crypto::error::backend_failure);
    }
    std::array<std::uint8_t, 33> const too_long{};
    BOOST_TEST(ecdsa_engine::sign(key_state, digest_bytes, too_long, signature_bytes).error() ==
               webcpp::crypto::error::backend_failure);
}

void recovery_id_guard() {
    auto const key_pair = key_of_one();
    auto const& key_state = webcpp::crypto::detail::secp256k1_access::key_state(key_pair);
    std::array<std::uint8_t, 32> const digest_bytes{4, 5, 6};
    std::array<std::uint8_t, 65> signature_bytes{};
    BOOST_TEST(recoverable_engine::sign(key_state, digest_bytes, signature_bytes).has_value());
    webcpp::crypto::detail::secp256k1_point recovered{};
    BOOST_TEST(recoverable_engine::recover(signature_bytes, digest_bytes, recovered));
    // An id above 3 is refused by the engine itself, before libsecp256k1.
    for (std::uint8_t const recovery_id : {std::uint8_t{4}, std::uint8_t{27}, std::uint8_t{255}}) {
        signature_bytes.back() = recovery_id;
        BOOST_TEST(!recoverable_engine::recover(signature_bytes, digest_bytes, recovered));
    }
}

void der_refusals() {
    std::array<std::uint8_t, 64> signature_bytes{};
    std::array<std::uint8_t, 72> der_bytes{};
    std::size_t der_size = 0;
    // r and s zero: no valid signature, nothing written.
    BOOST_TEST(!ecdsa_engine::to_der(signature_bytes, der_bytes, der_size));
    BOOST_TEST_EQ(der_size, 0U);
    std::array<std::uint8_t, 3> const not_der{0x30, 0x01, 0x00};
    BOOST_TEST(!ecdsa_engine::from_der(not_der, signature_bytes));
    BOOST_TEST(!ecdsa_engine::from_der({}, signature_bytes));
}
#endif

}  // namespace

int main() {
#ifdef WEBCPP_CRYPTO_HAS_SECP256K1
    extra_entropy_sizes();
    recovery_id_guard();
    der_refusals();
#endif
    return webcpp::test::exit_status(boost::report_errors());
}
