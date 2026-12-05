// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// The box capability concepts of detail::backend (backend-concepts design D1, D2, D4): every
// engine the table lists for crypto_box, the sealed box and crypto_kx satisfies its concept on
// every backend this target links; the concepts' sizes are the public types'; and for each
// concept a stand-in engine (support/backend_stand_in.hpp) satisfies it when complete and fails
// it with any one operation missing, not noexcept or of another result, or any one size parameter
// of another size, so that each requirement is shown to be checked.

#include "support/backend_stand_in.hpp"

#include <webcpp/crypto/config.hpp>
#include <webcpp/crypto/detail/backend/boxes.hpp>
#include <webcpp/crypto/key_exchange/kx.hpp>
#include <webcpp/crypto/public_key_encryption/box.hpp>
#include <webcpp/crypto/public_key_encryption/sealed_box.hpp>

#ifdef WEBCPP_CRYPTO_HAS_SODIUM
#include <webcpp/crypto/backends/sodium.hpp>
#endif

#include <boost/hash2/digest.hpp>

#include <array>
#include <cstddef>
#include <cstdint>

namespace backend = webcpp::crypto::detail::backend;
namespace key_exchange = webcpp::crypto::key_exchange;
namespace detail = webcpp::crypto::detail;
namespace families = webcpp::crypto::families;
namespace backends = webcpp::crypto::backends;

namespace {

// The shipped engines, on the backends this target links (the table's cells, crypto.json).

#ifdef WEBCPP_CRYPTO_HAS_SODIUM
static_assert(backend::box<detail::box_engine<families::box_xsalsa20poly1305, backends::sodium>>);
static_assert(backend::box<detail::box_engine<families::box_xchacha20poly1305, backends::sodium>>);
static_assert(
    backend::sealed_box<detail::sealed_box_engine<families::sealed_box, backends::sodium>>);
static_assert(backend::kx<detail::kx_engine<families::kx, backends::sodium>>);
// libsodium's X25519 state holds the secret key's bytes, which kx and the boxes read.
static_assert(detail::x25519_state_holds_secret_key<backends::sodium>);

// The concepts' sizes are the public types'.
static_assert(backend::kx_seed_size == key_exchange::kx_keypair<backends::sodium>::seed_size);
static_assert(backend::x25519_key_size ==
              key_exchange::kx_keypair<backends::sodium>::public_key_size);
static_assert(backend::kx_session_key_size ==
              key_exchange::kx_keypair<backends::sodium>::session_key_size);
#endif

// Stand-ins.

using backend_stand_in::bytes;
using backend_stand_in::const_bytes;
using backend_stand_in::defect;
using backend_stand_in::done;
using backend_stand_in::first_op;
using backend_stand_in::init_op;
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

inline constexpr std::size_t key_size = backend::x25519_key_size;

// box: init with the own secret key and the peer's public key, seal and open.

inline constexpr int seal_op = first_op;
inline constexpr int open_op = first_op + 1;
inline constexpr int box_secret_shape = first_op + 2;
inline constexpr int box_peer_shape = first_op + 3;
inline constexpr int box_seal_nonce_shape = first_op + 4;
inline constexpr int box_open_nonce_shape = first_op + 5;
inline constexpr int box_tag_shape = first_op + 6;
inline constexpr int box_check_shape = first_op + 7;

template <defect Defect>
struct box_stand_in : state_operations<Defect> {
    static result_of<Defect, init_op, result_void> init(
        state_type& /*engine_state*/, sized_input<Defect, box_secret_shape, key_size> /*own_key*/,
        sized_input<Defect, box_peer_shape, key_size> /*peer_key*/) noexcept(nothrow<Defect,
                                                                                     init_op>)
        requires present<Defect, init_op>
    {
        return done<result_of<Defect, init_op, result_void>>();
    }

    static result_of<Defect, seal_op, result_void> seal(
        state_type& /*engine_state*/,
        sized_input<Defect, box_seal_nonce_shape, backend::box_nonce_size> /*nonce_bytes*/,
        bytes /*data_bytes*/,
        shape_of<Defect, box_tag_shape, boost::hash2::digest<backend::box_tag_size>&,
                 boost::hash2::digest<backend::box_tag_size -
                                      1>&> /*tag_bytes*/) noexcept(nothrow<Defect, seal_op>)
        requires present<Defect, seal_op>
    {
        return done<result_of<Defect, seal_op, result_void>>();
    }

    static result_of<Defect, open_op, result_void> open(
        state_type& /*engine_state*/,
        sized_input<Defect, box_open_nonce_shape, backend::box_nonce_size> /*nonce_bytes*/,
        bytes /*data_bytes*/,
        shape_of<Defect, box_check_shape, std::array<std::uint8_t, backend::box_tag_size> const&,
                 std::array<std::uint8_t, backend::box_tag_size -
                                              1> const&> /*tag_bytes*/) noexcept(nothrow<Defect,
                                                                                         open_op>)
        requires present<Defect, open_op>
    {
        return done<result_of<Defect, open_op, result_void>>();
    }
};

template <defect Defect>
struct box_satisfied {
    static constexpr bool value = backend::box<box_stand_in<Defect>>;
};

static_assert(backend_stand_in::rejects_every_defect<box_satisfied, move_op, reset_op, init_op,
                                                     seal_op, open_op>);
static_assert(backend_stand_in::rejects_every_shape<box_satisfied, box_secret_shape, box_peer_shape,
                                                    box_seal_nonce_shape, box_open_nonce_shape,
                                                    box_tag_shape, box_check_shape>);

// sealed_box: static seal and open, no state.

inline constexpr int sealed_seal_op = 0;
inline constexpr int sealed_open_op = 1;
inline constexpr int sealed_seal_public_shape = 2;
inline constexpr int sealed_open_public_shape = 3;
inline constexpr int sealed_open_secret_shape = 4;

template <defect Defect>
struct sealed_box_stand_in {
    static result_of<Defect, sealed_seal_op, result_void> seal(
        sized_input<Defect, sealed_seal_public_shape, key_size> /*recipient_public_key*/,
        const_bytes /*message_bytes*/,
        bytes /*sealed_output*/) noexcept(nothrow<Defect, sealed_seal_op>)
        requires present<Defect, sealed_seal_op>
    {
        return done<result_of<Defect, sealed_seal_op, result_void>>();
    }

    static result_of<Defect, sealed_open_op, result_void> open(
        sized_input<Defect, sealed_open_public_shape, key_size> /*recipient_public_key*/,
        sized_input<Defect, sealed_open_secret_shape, key_size> /*recipient_secret_key*/,
        const_bytes /*sealed_bytes*/,
        bytes /*message_output*/) noexcept(nothrow<Defect, sealed_open_op>)
        requires present<Defect, sealed_open_op>
    {
        return done<result_of<Defect, sealed_open_op, result_void>>();
    }
};

template <defect Defect>
struct sealed_box_satisfied {
    static constexpr bool value = backend::sealed_box<sealed_box_stand_in<Defect>>;
};

static_assert(
    backend_stand_in::rejects_every_defect<sealed_box_satisfied, sealed_seal_op, sealed_open_op>);
static_assert(
    backend_stand_in::rejects_every_shape<sealed_box_satisfied, sealed_seal_public_shape,
                                          sealed_open_public_shape, sealed_open_secret_shape>);

// kx: static seed_keypair, client and server, no state; every key's size.

inline constexpr int seed_keypair_op = 0;
inline constexpr int client_op = 1;
inline constexpr int server_op = 2;
inline constexpr int seed_shape = 3;
inline constexpr int seed_secret_shape = 4;
/** The first of client's five shapes (secret, public, peer, receive, transmit); server's follow. */
inline constexpr int client_shape = 5;
inline constexpr int server_shape = 10;

template <defect Defect>
struct kx_stand_in {
    static result_of<Defect, seed_keypair_op, result_void> seed_keypair(
        sized_input<Defect, seed_shape, backend::kx_seed_size> /*seed_bytes*/,
        sized_output<Defect, seed_secret_shape,
                     key_size> /*secret_key_output*/) noexcept(nothrow<Defect, seed_keypair_op>)
        requires present<Defect, seed_keypair_op>
    {
        return done<result_of<Defect, seed_keypair_op, result_void>>();
    }

    static result_of<Defect, client_op, result_void> client(
        sized_input<Defect, client_shape, key_size> /*secret_key*/,
        sized_input<Defect, client_shape + 1, key_size> /*public_key*/,
        sized_input<Defect, client_shape + 2, key_size> /*peer_public_key*/,
        sized_output<Defect, client_shape + 3, backend::kx_session_key_size> /*receive_key*/,
        sized_output<Defect, client_shape + 4,
                     backend::kx_session_key_size> /*transmit_key*/) noexcept(nothrow<Defect,
                                                                                      client_op>)
        requires present<Defect, client_op>
    {
        return done<result_of<Defect, client_op, result_void>>();
    }

    static result_of<Defect, server_op, result_void> server(
        sized_input<Defect, server_shape, key_size> /*secret_key*/,
        sized_input<Defect, server_shape + 1, key_size> /*public_key*/,
        sized_input<Defect, server_shape + 2, key_size> /*peer_public_key*/,
        sized_output<Defect, server_shape + 3, backend::kx_session_key_size> /*receive_key*/,
        sized_output<Defect, server_shape + 4,
                     backend::kx_session_key_size> /*transmit_key*/) noexcept(nothrow<Defect,
                                                                                      server_op>)
        requires present<Defect, server_op>
    {
        return done<result_of<Defect, server_op, result_void>>();
    }
};

template <defect Defect>
struct kx_satisfied {
    static constexpr bool value = backend::kx<kx_stand_in<Defect>>;
};

static_assert(
    backend_stand_in::rejects_every_defect<kx_satisfied, seed_keypair_op, client_op, server_op>);
static_assert(backend_stand_in::rejects_every_shape<
              kx_satisfied, seed_shape, seed_secret_shape, client_shape, client_shape + 1,
              client_shape + 2, client_shape + 3, client_shape + 4, server_shape, server_shape + 1,
              server_shape + 2, server_shape + 3, server_shape + 4>);

}  // namespace

int main() {
    return 0;
}
