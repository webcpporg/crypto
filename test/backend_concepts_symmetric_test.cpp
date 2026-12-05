// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// The symmetric and box capability concepts of detail::backend (backend-concepts design D1, D2,
// D4): every engine the table lists for the AES block cipher, GCM, the AEADs, the secret boxes,
// the raw stream cipher, the single-use key authenticator, crypto_box, the sealed box and
// crypto_kx satisfies its concept on every backend this target links; and a stand-in engine that
// lacks one operation, or gives it the wrong result or no noexcept, satisfies none, one stand-in
// per requirement, so that each requirement is shown to be checked.

#include <webcpp/crypto/authenticators/poly1305.hpp>
#include <webcpp/crypto/ciphers/aead.hpp>
#include <webcpp/crypto/ciphers/aes.hpp>
#include <webcpp/crypto/ciphers/gcm.hpp>
#include <webcpp/crypto/ciphers/stream_cipher.hpp>
#include <webcpp/crypto/config.hpp>
#include <webcpp/crypto/detail/backend/boxes.hpp>
#include <webcpp/crypto/detail/backend/symmetric.hpp>
#include <webcpp/crypto/key_exchange/kx.hpp>
#include <webcpp/crypto/public_key_encryption/box.hpp>
#include <webcpp/crypto/public_key_encryption/sealed_box.hpp>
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
#include <boost/system/result.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>

namespace backend = webcpp::crypto::detail::backend;
namespace detail = webcpp::crypto::detail;
namespace families = webcpp::crypto::families;
namespace backends = webcpp::crypto::backends;

namespace {

using fallible = boost::system::result<void>;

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
static_assert(backend::box<detail::box_engine<families::box_xsalsa20poly1305, backends::sodium>,
                           families::box_xsalsa20poly1305>);
static_assert(backend::box<detail::box_engine<families::box_xchacha20poly1305, backends::sodium>,
                           families::box_xchacha20poly1305>);
static_assert(
    backend::sealed_box<detail::sealed_box_engine<families::sealed_box, backends::sodium>>);
static_assert(backend::kx<detail::kx_engine<families::kx, backends::sodium>>);
#endif

// Stand-ins: a complete engine per concept, then one stand-in per requirement that breaks it.

struct stand_in_state {};

using digest = boost::hash2::digest<16>;
using tag_array = std::array<std::uint8_t, 16>;
using bytes = std::span<std::uint8_t>;
using const_bytes = std::span<std::uint8_t const>;

struct keyed_base {
    using state = stand_in_state;

    static fallible init(stand_in_state& /*engine_state*/, const_bytes /*input_bytes*/) noexcept {
        return {};
    }

    static void move(stand_in_state& /*engine_state*/, state& /*argument*/) noexcept {}

    static void reset(stand_in_state& /*engine_state*/) noexcept {}
};

struct block_complete : keyed_base {
    static fallible encrypt(stand_in_state& /*engine_state*/, bytes /*data_bytes*/) noexcept {
        return {};
    }

    static fallible decrypt(stand_in_state& /*engine_state*/, bytes /*data_bytes*/) noexcept {
        return {};
    }
};

struct block_without_decrypt : keyed_base {
    static fallible encrypt(stand_in_state& /*engine_state*/, bytes /*data_bytes*/) noexcept {
        return {};
    }
};

struct block_throwing_encrypt : keyed_base {
    static fallible encrypt(stand_in_state& /*engine_state*/, bytes /*data_bytes*/) { return {}; }

    static fallible decrypt(stand_in_state& /*engine_state*/, bytes /*data_bytes*/) noexcept {
        return {};
    }
};

struct block_without_reset {
    using state = stand_in_state;

    static fallible init(stand_in_state& /*engine_state*/, const_bytes /*input_bytes*/) noexcept {
        return {};
    }

    static void move(stand_in_state& /*engine_state*/, state& /*argument*/) noexcept {}

    static fallible encrypt(stand_in_state& /*engine_state*/, bytes /*data_bytes*/) noexcept {
        return {};
    }

    static fallible decrypt(stand_in_state& /*engine_state*/, bytes /*data_bytes*/) noexcept {
        return {};
    }
};

struct block_bool_init {
    using state = stand_in_state;

    static bool init(stand_in_state& /*engine_state*/, const_bytes /*input_bytes*/) noexcept {
        return true;
    }

    static void move(stand_in_state& /*engine_state*/, state& /*argument*/) noexcept {}

    static void reset(stand_in_state& /*engine_state*/) noexcept {}

    static fallible encrypt(stand_in_state& /*engine_state*/, bytes /*data_bytes*/) noexcept {
        return {};
    }

    static fallible decrypt(stand_in_state& /*engine_state*/, bytes /*data_bytes*/) noexcept {
        return {};
    }
};

static_assert(backend::block_cipher<block_complete>);
static_assert(!backend::block_cipher<block_without_decrypt>);
static_assert(!backend::block_cipher<block_throwing_encrypt>);
static_assert(!backend::block_cipher<block_without_reset>);
static_assert(!backend::block_cipher<block_bool_init>);

struct gcm_operations : keyed_base {
    static fallible start(stand_in_state& /*engine_state*/, bool /*is_sealing*/,
                          const_bytes /*input_bytes*/, const_bytes /*input_bytes_2*/) noexcept {
        return {};
    }

    static fallible run(stand_in_state& /*engine_state*/, bytes /*data_bytes*/) noexcept {
        return {};
    }

    static fallible tag(stand_in_state& /*engine_state*/, digest& /*tag_output*/) noexcept {
        return {};
    }
};

struct gcm_complete : gcm_operations {
    static fallible check(stand_in_state& /*engine_state*/,
                          tag_array const& /*expected_tag*/) noexcept {
        return {};
    }

    static void abandon(stand_in_state& /*engine_state*/) noexcept {}
};

struct gcm_without_check : gcm_operations {
    static void abandon(stand_in_state& /*engine_state*/) noexcept {}
};

struct gcm_without_abandon : gcm_operations {
    static fallible check(stand_in_state& /*engine_state*/,
                          tag_array const& /*expected_tag*/) noexcept {
        return {};
    }
};

static_assert(backend::gcm<gcm_complete>);
static_assert(!backend::gcm<gcm_without_check>);
static_assert(!backend::gcm<gcm_without_abandon>);

struct aead_complete : keyed_base {
    static fallible seal(stand_in_state& /*engine_state*/, const_bytes /*input_bytes*/,
                         const_bytes /*input_bytes_2*/, bytes /*data_bytes*/,
                         digest& /*tag_output*/) noexcept {
        return {};
    }

    static fallible open(stand_in_state& /*engine_state*/, const_bytes /*input_bytes*/,
                         const_bytes /*input_bytes_2*/, bytes /*data_bytes*/,
                         tag_array const& /*expected_tag*/) noexcept {
        return {};
    }
};

struct aead_without_open : keyed_base {
    static fallible seal(stand_in_state& /*engine_state*/, const_bytes /*input_bytes*/,
                         const_bytes /*input_bytes_2*/, bytes /*data_bytes*/,
                         digest& /*tag_output*/) noexcept {
        return {};
    }
};

struct aead_without_associated_data : keyed_base {
    static fallible seal(stand_in_state& /*engine_state*/, const_bytes /*input_bytes*/,
                         bytes /*data_bytes*/, digest& /*tag_output*/) noexcept {
        return {};
    }

    static fallible open(stand_in_state& /*engine_state*/, const_bytes /*input_bytes*/,
                         bytes /*data_bytes*/, tag_array const& /*expected_tag*/) noexcept {
        return {};
    }
};

static_assert(backend::aead<aead_complete, families::chacha20_poly1305>);
static_assert(!backend::aead<aead_without_open, families::chacha20_poly1305>);
static_assert(!backend::aead<aead_without_associated_data, families::chacha20_poly1305>);

struct stream_complete : keyed_base {
    static fallible apply(stand_in_state& /*engine_state*/,
                          std::span<std::uint8_t const, 12> /*nonce_bytes*/,
                          std::uint32_t /*initial_counter*/, bytes /*data_bytes*/) noexcept {
        return {};
    }
};

struct stream_without_counter : keyed_base {
    static fallible apply(stand_in_state& /*engine_state*/,
                          std::span<std::uint8_t const, 12> /*nonce_bytes*/,
                          bytes /*data_bytes*/) noexcept {
        return {};
    }
};

struct stream_without_move {
    using state = stand_in_state;

    static fallible init(stand_in_state& /*engine_state*/, const_bytes /*input_bytes*/) noexcept {
        return {};
    }

    static void reset(stand_in_state& /*engine_state*/) noexcept {}

    static fallible apply(stand_in_state& /*engine_state*/,
                          std::span<std::uint8_t const, 12> /*nonce_bytes*/,
                          std::uint32_t /*initial_counter*/, bytes /*data_bytes*/) noexcept {
        return {};
    }
};

static_assert(backend::stream_cipher<stream_complete, families::chacha20>);
static_assert(!backend::stream_cipher<stream_without_counter, families::chacha20>);
static_assert(!backend::stream_cipher<stream_without_move, families::chacha20>);
// A stream cipher is no AEAD, and an AEAD no stream cipher.
static_assert(!backend::aead<stream_complete, families::chacha20_poly1305>);
static_assert(!backend::stream_cipher<aead_complete, families::chacha20>);

struct authenticator_complete {
    static fallible authenticate(std::span<std::uint8_t const, 32> /*key_bytes*/,
                                 const_bytes /*input_bytes*/,
                                 std::span<std::uint8_t, 16> /*tag_bytes*/) noexcept {
        return {};
    }
};

struct authenticator_throwing {
    static fallible authenticate(std::span<std::uint8_t const, 32> /*key_bytes*/,
                                 const_bytes /*input_bytes*/,
                                 std::span<std::uint8_t, 16> /*tag_bytes*/) {
        return {};
    }
};

struct authenticator_void {
    static void authenticate(std::span<std::uint8_t const, 32> /*key_bytes*/,
                             const_bytes /*input_bytes*/,
                             std::span<std::uint8_t, 16> /*tag_bytes*/) noexcept {}
};

static_assert(backend::authenticator<authenticator_complete, families::poly1305>);
static_assert(!backend::authenticator<authenticator_throwing, families::poly1305>);
static_assert(!backend::authenticator<authenticator_void, families::poly1305>);

struct box_like_secretbox : keyed_base {
    static fallible seal(stand_in_state& /*engine_state*/,
                         std::span<std::uint8_t const, 24> /*nonce_bytes*/, bytes /*data_bytes*/,
                         digest& /*tag_output*/) noexcept {
        return {};
    }

    static fallible open(stand_in_state& /*engine_state*/,
                         std::span<std::uint8_t const, 24> /*nonce_bytes*/, bytes /*data_bytes*/,
                         tag_array const& /*expected_tag*/) noexcept {
        return {};
    }
};

struct secretbox_wrong_nonce : keyed_base {
    static fallible seal(stand_in_state& /*engine_state*/,
                         std::span<std::uint8_t const, 12> /*nonce_bytes*/, bytes /*data_bytes*/,
                         digest& /*tag_output*/) noexcept {
        return {};
    }

    static fallible open(stand_in_state& /*engine_state*/,
                         std::span<std::uint8_t const, 12> /*nonce_bytes*/, bytes /*data_bytes*/,
                         tag_array const& /*expected_tag*/) noexcept {
        return {};
    }
};

static_assert(backend::authenticated_box<box_like_secretbox, families::secretbox_xsalsa20poly1305>);
static_assert(
    !backend::authenticated_box<secretbox_wrong_nonce, families::secretbox_xsalsa20poly1305>);

struct box_complete {
    using state = stand_in_state;

    static fallible init(stand_in_state& /*engine_state*/,
                         std::span<std::uint8_t const, 32> /*key_bytes*/,
                         std::span<std::uint8_t const, 32> /*key_bytes_2*/) noexcept {
        return {};
    }

    static void move(stand_in_state& /*engine_state*/, state& /*argument*/) noexcept {}

    static void reset(stand_in_state& /*engine_state*/) noexcept {}

    static fallible seal(stand_in_state& /*engine_state*/,
                         std::span<std::uint8_t const, 24> /*nonce_bytes*/, bytes /*data_bytes*/,
                         digest& /*tag_output*/) noexcept {
        return {};
    }

    static fallible open(stand_in_state& /*engine_state*/,
                         std::span<std::uint8_t const, 24> /*nonce_bytes*/, bytes /*data_bytes*/,
                         tag_array const& /*expected_tag*/) noexcept {
        return {};
    }
};

// A secret box's init takes one key; a box's, the own secret key and the peer's public key.
static_assert(backend::box<box_complete, families::box_xsalsa20poly1305>);
static_assert(!backend::box<box_like_secretbox, families::box_xsalsa20poly1305>);
static_assert(!backend::authenticated_box<box_complete, families::secretbox_xsalsa20poly1305>);

struct sealed_box_complete {
    static fallible seal(std::span<std::uint8_t const, 32> /*key_bytes*/,
                         const_bytes /*input_bytes*/, bytes /*data_bytes*/) noexcept {
        return {};
    }

    static fallible open(std::span<std::uint8_t const, 32> /*key_bytes*/,
                         std::span<std::uint8_t const, 32> /*key_bytes_2*/,
                         const_bytes /*input_bytes*/, bytes /*data_bytes*/) noexcept {
        return {};
    }
};

struct sealed_box_without_open {
    static fallible seal(std::span<std::uint8_t const, 32> /*key_bytes*/,
                         const_bytes /*input_bytes*/, bytes /*data_bytes*/) noexcept {
        return {};
    }
};

static_assert(backend::sealed_box<sealed_box_complete>);
static_assert(!backend::sealed_box<sealed_box_without_open>);

using key32 = std::span<std::uint8_t const, 32>;
using out32 = std::span<std::uint8_t, 32>;

struct kx_complete {
    static fallible seed_keypair(key32 /*key_bytes*/, out32 /*output_bytes*/) noexcept {
        return {};
    }

    static fallible client(key32 /*key_bytes*/, key32 /*key_bytes_2*/, key32 /*key_bytes_3*/,
                           out32 /*output_bytes*/, out32 /*output_bytes_2*/) noexcept {
        return {};
    }

    static fallible server(key32 /*key_bytes*/, key32 /*key_bytes_2*/, key32 /*key_bytes_3*/,
                           out32 /*output_bytes*/, out32 /*output_bytes_2*/) noexcept {
        return {};
    }
};

struct kx_without_server {
    static fallible seed_keypair(key32 /*key_bytes*/, out32 /*output_bytes*/) noexcept {
        return {};
    }

    static fallible client(key32 /*key_bytes*/, key32 /*key_bytes_2*/, key32 /*key_bytes_3*/,
                           out32 /*output_bytes*/, out32 /*output_bytes_2*/) noexcept {
        return {};
    }
};

static_assert(backend::kx<kx_complete>);
static_assert(!backend::kx<kx_without_server>);

}  // namespace

int main() {
    return 0;
}
