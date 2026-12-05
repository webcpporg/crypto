// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// The symmetric capability concepts of detail::backend (backend-concepts design D1, D2, D4):
// every engine the table lists for the AES block cipher, GCM, the AEADs, the secret boxes, the raw
// stream cipher and the single-use key authenticator satisfies its concept on every backend this
// target links; and for each concept a stand-in engine (support/backend_stand_in.hpp) satisfies
// it when complete and fails it with any one operation missing, not noexcept or of another result,
// or any one size or type parameter of another shape, so that each requirement is shown to be
// checked.

#include "support/backend_stand_in.hpp"

#include <webcpp/crypto/authenticators/poly1305.hpp>
#include <webcpp/crypto/ciphers/aead.hpp>
#include <webcpp/crypto/ciphers/aes.hpp>
#include <webcpp/crypto/ciphers/gcm.hpp>
#include <webcpp/crypto/ciphers/stream_cipher.hpp>
#include <webcpp/crypto/config.hpp>
#include <webcpp/crypto/detail/backend/symmetric.hpp>
#include <webcpp/crypto/secret_key_encryption/secretbox.hpp>

#ifdef WEBCPP_CRYPTO_HAS_BEARSSL
#include <webcpp/crypto/backends/bearssl.hpp>
#endif
#ifdef WEBCPP_CRYPTO_HAS_CTAES
#include <webcpp/crypto/backends/ctaes.hpp>
#endif
#ifdef WEBCPP_CRYPTO_HAS_OPENSSL
#include <webcpp/crypto/backends/openssl.hpp>
#endif
#ifdef WEBCPP_CRYPTO_HAS_SODIUM
#include <webcpp/crypto/backends/sodium.hpp>
#endif

#include <boost/hash2/digest.hpp>

#include <array>
#include <cstddef>
#include <cstdint>

namespace backend = webcpp::crypto::detail::backend;
namespace detail = webcpp::crypto::detail;
namespace families = webcpp::crypto::families;
namespace backends = webcpp::crypto::backends;

namespace {

// The shipped engines, on the backends this target links (the table's cells, crypto.json).

template <class Backend, std::size_t... KeySizes>
inline constexpr bool all_gcm = (backend::gcm<detail::gcm_engine<Backend, KeySizes>> && ...);

template <class Backend, std::size_t... KeySizes>
inline constexpr bool all_block =
    (backend::block_cipher<detail::block_engine<Backend, KeySizes>> && ...);

#ifdef WEBCPP_CRYPTO_HAS_BEARSSL
static_assert(all_gcm<backends::bearssl, 16, 24, 32>);
static_assert(backend::aead<detail::aead_engine<families::chacha20_poly1305, backends::bearssl>,
                            families::chacha20_poly1305>);
static_assert(backend::stream_cipher<detail::stream_engine<families::chacha20, backends::bearssl>,
                                     families::chacha20>);
#endif

#ifdef WEBCPP_CRYPTO_HAS_CTAES
static_assert(all_block<backends::ctaes, 16, 24, 32>);
#endif

#ifdef WEBCPP_CRYPTO_HAS_BEARSSL
// BearSSL's block_engine is a refusal of its own (it exports AES only inside its modes), whose
// templated members, with their explicit return types, meet block_cipher's requirements without
// instantiating the refusal (ruling 1.1-M10): it carries no specialisation marker, so the table's
// two-way check never counts it as a capability (design D5, R7).
static_assert(!detail::specialized_engine_v<detail::block_engine<backends::bearssl, 16>>);
static_assert(!detail::specialized_engine_v<detail::block_engine<backends::bearssl, 24>>);
static_assert(!detail::specialized_engine_v<detail::block_engine<backends::bearssl, 32>>);
static_assert(detail::specialized_engine_v<detail::gcm_engine<backends::bearssl, 32>>);
#endif

#ifdef WEBCPP_CRYPTO_HAS_OPENSSL
static_assert(all_gcm<backends::openssl, 16, 24, 32>);
static_assert(all_block<backends::openssl, 16, 24, 32>);
static_assert(backend::aead<detail::aead_engine<families::chacha20_poly1305, backends::openssl>,
                            families::chacha20_poly1305>);
static_assert(backend::stream_cipher<detail::stream_engine<families::chacha20, backends::openssl>,
                                     families::chacha20>);
static_assert(
    backend::authenticator<detail::authenticator_engine<families::poly1305, backends::openssl>,
                           families::poly1305>);
#endif

#ifdef WEBCPP_CRYPTO_HAS_SODIUM
template <class Family>
using sodium_aead = detail::aead_engine<Family, backends::sodium>;
static_assert(backend::aead<sodium_aead<families::chacha20_poly1305>, families::chacha20_poly1305>);
static_assert(backend::aead<sodium_aead<families::chacha20_poly1305_original>,
                            families::chacha20_poly1305_original>);
static_assert(
    backend::aead<sodium_aead<families::xchacha20_poly1305>, families::xchacha20_poly1305>);
static_assert(backend::stream_cipher<detail::stream_engine<families::chacha20, backends::sodium>,
                                     families::chacha20>);
static_assert(
    backend::authenticator<detail::authenticator_engine<families::poly1305, backends::sodium>,
                           families::poly1305>);
static_assert(backend::authenticated_box<
              detail::secretbox_engine<families::secretbox_xsalsa20poly1305, backends::sodium>,
              families::secretbox_xsalsa20poly1305>);
static_assert(backend::authenticated_box<
              detail::secretbox_engine<families::secretbox_xchacha20poly1305, backends::sodium>,
              families::secretbox_xchacha20poly1305>);
#endif

// Stand-ins, their sizes and types the families' own.

using backend_stand_in::bytes;
using backend_stand_in::const_bytes;
using backend_stand_in::defect;
using backend_stand_in::done;
using backend_stand_in::first_op;
using backend_stand_in::init_op;
using backend_stand_in::keyed_operations;
using backend_stand_in::move_op;
using backend_stand_in::nothrow;
using backend_stand_in::present;
using backend_stand_in::reset_op;
using backend_stand_in::result_of;
using backend_stand_in::result_void;
using backend_stand_in::shape_of;
using backend_stand_in::sized_input;
using backend_stand_in::sized_output;
using backend_stand_in::state_type;

/** A tag output of `Size` bytes, or of one byte less under shape `Target`'s defect. */
template <defect Defect, int Target, std::size_t Size>
using tag_output =
    shape_of<Defect, Target, boost::hash2::digest<Size>&, boost::hash2::digest<Size - 1>&>;

/** An expected tag of `Size` bytes, or of one byte less under shape `Target`'s defect. */
template <defect Defect, int Target, std::size_t Size>
using expected_tag = shape_of<Defect, Target, std::array<std::uint8_t, Size> const&,
                              std::array<std::uint8_t, Size - 1> const&>;

// block_cipher: encrypt and decrypt, over keyed state operations.

inline constexpr int encrypt_op = first_op;
inline constexpr int decrypt_op = first_op + 1;

template <defect Defect>
struct block_stand_in : keyed_operations<Defect> {
    static result_of<Defect, encrypt_op, result_void> encrypt(
        state_type& /*engine_state*/, bytes /*block_bytes*/) noexcept(nothrow<Defect, encrypt_op>)
        requires present<Defect, encrypt_op>
    {
        return done<result_of<Defect, encrypt_op, result_void>>();
    }

    static result_of<Defect, decrypt_op, result_void> decrypt(
        state_type& /*engine_state*/, bytes /*block_bytes*/) noexcept(nothrow<Defect, decrypt_op>)
        requires present<Defect, decrypt_op>
    {
        return done<result_of<Defect, decrypt_op, result_void>>();
    }
};

template <defect Defect>
struct block_satisfied {
    static constexpr bool value = backend::block_cipher<block_stand_in<Defect>>;
};

static_assert(backend_stand_in::rejects_every_defect<block_satisfied, move_op, reset_op, init_op,
                                                     encrypt_op, decrypt_op>);

// gcm: start, run, tag, check and abandon; the tag's two sizes.

inline constexpr int start_op = first_op;
inline constexpr int run_op = first_op + 1;
inline constexpr int tag_op = first_op + 2;
inline constexpr int check_op = first_op + 3;
inline constexpr int abandon_op = first_op + 4;
inline constexpr int gcm_tag_shape = first_op + 5;
inline constexpr int gcm_check_shape = first_op + 6;
inline constexpr std::size_t gcm_tag_size = 16;

template <defect Defect>
struct gcm_stand_in : keyed_operations<Defect> {
    static result_of<Defect, start_op, result_void> start(
        state_type& /*engine_state*/, bool /*is_sealing*/, const_bytes /*nonce_bytes*/,
        const_bytes /*associated_data_bytes*/) noexcept(nothrow<Defect, start_op>)
        requires present<Defect, start_op>
    {
        return done<result_of<Defect, start_op, result_void>>();
    }

    static result_of<Defect, run_op, result_void> run(
        state_type& /*engine_state*/, bytes /*data_bytes*/) noexcept(nothrow<Defect, run_op>)
        requires present<Defect, run_op>
    {
        return done<result_of<Defect, run_op, result_void>>();
    }

    static result_of<Defect, tag_op, result_void> tag(
        state_type& /*engine_state*/,
        tag_output<Defect, gcm_tag_shape, gcm_tag_size> /*tag_bytes*/) noexcept(nothrow<Defect,
                                                                                        tag_op>)
        requires present<Defect, tag_op>
    {
        return done<result_of<Defect, tag_op, result_void>>();
    }

    static result_of<Defect, check_op, result_void> check(
        state_type& /*engine_state*/,
        expected_tag<Defect, gcm_check_shape,
                     gcm_tag_size> /*tag_bytes*/) noexcept(nothrow<Defect, check_op>)
        requires present<Defect, check_op>
    {
        return done<result_of<Defect, check_op, result_void>>();
    }

    static result_of<Defect, abandon_op, void> abandon(state_type& /*engine_state*/) noexcept(
        nothrow<Defect, abandon_op>)
        requires present<Defect, abandon_op>
    {
        return done<result_of<Defect, abandon_op, void>>();
    }
};

template <defect Defect>
struct gcm_satisfied {
    static constexpr bool value = backend::gcm<gcm_stand_in<Defect>>;
};

static_assert(
    backend_stand_in::rejects_every_defect<gcm_satisfied, move_op, reset_op, init_op, start_op,
                                           run_op, tag_op, check_op, abandon_op>);
static_assert(backend_stand_in::rejects_every_shape<gcm_satisfied, gcm_tag_shape, gcm_check_shape>);

// aead: seal and open, the family's tag size.

using aead_family = families::chacha20_poly1305;
inline constexpr int seal_op = first_op;
inline constexpr int open_op = first_op + 1;
inline constexpr int aead_tag_shape = first_op + 2;
inline constexpr int aead_check_shape = first_op + 3;

template <defect Defect>
struct aead_stand_in : keyed_operations<Defect> {
    static result_of<Defect, seal_op, result_void> seal(
        state_type& /*engine_state*/, const_bytes /*nonce_bytes*/,
        const_bytes /*associated_data_bytes*/, bytes /*data_bytes*/,
        tag_output<Defect, aead_tag_shape,
                   aead_family::tag_size> /*tag_bytes*/) noexcept(nothrow<Defect, seal_op>)
        requires present<Defect, seal_op>
    {
        return done<result_of<Defect, seal_op, result_void>>();
    }

    static result_of<Defect, open_op, result_void> open(
        state_type& /*engine_state*/, const_bytes /*nonce_bytes*/,
        const_bytes /*associated_data_bytes*/, bytes /*data_bytes*/,
        expected_tag<Defect, aead_check_shape,
                     aead_family::tag_size> /*tag_bytes*/) noexcept(nothrow<Defect, open_op>)
        requires present<Defect, open_op>
    {
        return done<result_of<Defect, open_op, result_void>>();
    }
};

template <defect Defect>
struct aead_satisfied {
    static constexpr bool value = backend::aead<aead_stand_in<Defect>, aead_family>;
};

static_assert(backend_stand_in::rejects_every_defect<aead_satisfied, move_op, reset_op, init_op,
                                                     seal_op, open_op>);
static_assert(
    backend_stand_in::rejects_every_shape<aead_satisfied, aead_tag_shape, aead_check_shape>);

// authenticated_box: seal and open without associated data, the family's nonce and tag sizes.

using secretbox_family = families::secretbox_xsalsa20poly1305;
inline constexpr int secretbox_seal_nonce_shape = first_op + 2;
inline constexpr int secretbox_open_nonce_shape = first_op + 3;
inline constexpr int secretbox_tag_shape = first_op + 4;
inline constexpr int secretbox_check_shape = first_op + 5;

template <defect Defect>
struct secretbox_stand_in : keyed_operations<Defect> {
    static result_of<Defect, seal_op, result_void> seal(
        state_type& /*engine_state*/,
        sized_input<Defect, secretbox_seal_nonce_shape, secretbox_family::nonce_size>
        /*nonce_bytes*/,
        bytes /*data_bytes*/,
        tag_output<Defect, secretbox_tag_shape,
                   secretbox_family::tag_size> /*tag_bytes*/) noexcept(nothrow<Defect, seal_op>)
        requires present<Defect, seal_op>
    {
        return done<result_of<Defect, seal_op, result_void>>();
    }

    static result_of<Defect, open_op, result_void> open(
        state_type& /*engine_state*/,
        sized_input<Defect, secretbox_open_nonce_shape, secretbox_family::nonce_size>
        /*nonce_bytes*/,
        bytes /*data_bytes*/,
        expected_tag<Defect, secretbox_check_shape, secretbox_family::tag_size>
        /*tag_bytes*/) noexcept(nothrow<Defect, open_op>)
        requires present<Defect, open_op>
    {
        return done<result_of<Defect, open_op, result_void>>();
    }
};

template <defect Defect>
struct secretbox_satisfied {
    static constexpr bool value =
        backend::authenticated_box<secretbox_stand_in<Defect>, secretbox_family>;
};

static_assert(backend_stand_in::rejects_every_defect<secretbox_satisfied, move_op, reset_op,
                                                     init_op, seal_op, open_op>);
static_assert(backend_stand_in::rejects_every_shape<secretbox_satisfied, secretbox_seal_nonce_shape,
                                                    secretbox_open_nonce_shape, secretbox_tag_shape,
                                                    secretbox_check_shape>);

// stream_cipher: apply, the family's nonce size and counter type. The counter is taken by value,
// so any integer type converts, wider or narrower; the wrong shape is a counter the family's type
// cannot become, and the width is the family's, pinned by the public type.

using stream_family = families::chacha20;
inline constexpr int apply_op = first_op;
inline constexpr int stream_nonce_shape = first_op + 1;
inline constexpr int stream_counter_shape = first_op + 2;

/** A counter the family's `counter_type` does not convert to. */
struct unrelated_counter {};

template <defect Defect>
struct stream_stand_in : keyed_operations<Defect> {
    static result_of<Defect, apply_op, result_void> apply(
        state_type& /*engine_state*/,
        sized_input<Defect, stream_nonce_shape, stream_family::nonce_size> /*nonce_bytes*/,
        shape_of<Defect, stream_counter_shape, stream_family::counter_type, unrelated_counter>
        /*initial_counter*/,
        bytes /*data_bytes*/) noexcept(nothrow<Defect, apply_op>)
        requires present<Defect, apply_op>
    {
        return done<result_of<Defect, apply_op, result_void>>();
    }
};

template <defect Defect>
struct stream_satisfied {
    static constexpr bool value = backend::stream_cipher<stream_stand_in<Defect>, stream_family>;
};

static_assert(
    backend_stand_in::rejects_every_defect<stream_satisfied, move_op, reset_op, init_op, apply_op>);
static_assert(backend_stand_in::rejects_every_shape<stream_satisfied, stream_nonce_shape,
                                                    stream_counter_shape>);

// authenticator: one static authenticate, no state; the family's key and tag sizes.

using authenticator_family = families::poly1305;
inline constexpr int authenticate_op = 0;
inline constexpr int authenticator_key_shape = 1;
inline constexpr int authenticator_tag_shape = 2;

template <defect Defect>
struct authenticator_stand_in {
    static result_of<Defect, authenticate_op, result_void> authenticate(
        sized_input<Defect, authenticator_key_shape, authenticator_family::key_size>
        /*key_bytes*/,
        const_bytes /*message_bytes*/,
        sized_output<Defect, authenticator_tag_shape, authenticator_family::tag_size>
        /*tag_bytes*/) noexcept(nothrow<Defect, authenticate_op>)
        requires present<Defect, authenticate_op>
    {
        return done<result_of<Defect, authenticate_op, result_void>>();
    }
};

template <defect Defect>
struct authenticator_satisfied {
    static constexpr bool value =
        backend::authenticator<authenticator_stand_in<Defect>, authenticator_family>;
};

static_assert(backend_stand_in::rejects_every_defect<authenticator_satisfied, authenticate_op>);
static_assert(backend_stand_in::rejects_every_shape<
              authenticator_satisfied, authenticator_key_shape, authenticator_tag_shape>);

// The concepts do not overlap: a stream cipher is no AEAD, an AEAD no stream cipher, and a secret
// box (no associated data) no AEAD.
static_assert(!backend::aead<stream_stand_in<defect{}>, aead_family>);
static_assert(!backend::stream_cipher<aead_stand_in<defect{}>, stream_family>);
static_assert(!backend::aead<secretbox_stand_in<defect{}>, aead_family>);

}  // namespace

int main() {
    return 0;
}
