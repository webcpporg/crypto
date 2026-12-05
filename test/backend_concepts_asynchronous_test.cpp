// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// The asynchronous capability concepts of detail::backend (backend-concepts design D4, D6): a
// stand-in `async_engine` (support/backend_stand_in.hpp's defect selector) satisfies every concept
// when complete, and fails them with any one operation missing or any one operation taking another
// executor type than the one the program gives. The concepts constrain neither noexcept nor the
// result, both the completion token's. No backend ships an asynchronous engine; task 2.3's
// test-only opaque backend asserts them on a real one.

#include "support/backend_stand_in.hpp"

#include <webcpp/crypto/detail/backend/asynchronous.hpp>

namespace backend = webcpp::crypto::detail::backend;

namespace {

using backend_stand_in::bytes;
using backend_stand_in::const_bytes;
using backend_stand_in::defect;
using backend_stand_in::present;
using backend_stand_in::shape_of;

/** The executor the program gives. */
struct stand_in_executor {};

/** An executor the program does not give. */
struct other_executor {};

/** The completion token, taken by value. */
struct stand_in_token {};

/** The public types the operations take. */
struct stand_in_keypair {};

struct stand_in_cipher {};

struct stand_in_aead {};

struct stand_in_scheme {};

struct stand_in_policy {};

struct stand_in_signature {};

struct stand_in_public_key {};

inline constexpr int from_secret_op = 0;
inline constexpr int from_key_op = 1;
inline constexpr int generate_op = 2;
inline constexpr int seal_op = 3;
inline constexpr int open_op = 4;
inline constexpr int sign_op = 5;
inline constexpr int verify_op = 6;
inline constexpr int agree_op = 7;
inline constexpr int export_op = 8;
/** Each operation's executor shape: its operation's number plus this. */
inline constexpr int executor_shape = 9;

/** The executor operation `Operation` takes, or another type under its shape's defect. */
template <defect Defect, int Operation>
using executor_of = shape_of<Defect, Operation + executor_shape, stand_in_executor, other_executor>;

template <defect Defect>
struct async_stand_in {
    template <class Keypair>
    static void from_secret(executor_of<Defect, from_secret_op> /*completion_executor*/,
                            const_bytes /*secret_bytes*/, stand_in_token /*token*/)
        requires present<Defect, from_secret_op>
    {}

    template <class Cipher>
    static void from_key(executor_of<Defect, from_key_op> /*completion_executor*/,
                         const_bytes /*key_bytes*/, stand_in_token /*token*/)
        requires present<Defect, from_key_op>
    {}

    template <class Keypair>
    static void generate(executor_of<Defect, generate_op> /*completion_executor*/,
                         stand_in_token /*token*/)
        requires present<Defect, generate_op>
    {}

    static void seal(executor_of<Defect, seal_op> /*completion_executor*/, stand_in_aead& /*aead*/,
                     const_bytes /*nonce_bytes*/, const_bytes /*associated_data_bytes*/,
                     bytes /*data_bytes*/, stand_in_token /*token*/)
        requires present<Defect, seal_op>
    {}

    static void open(executor_of<Defect, open_op> /*completion_executor*/, stand_in_aead& /*aead*/,
                     const_bytes /*nonce_bytes*/, const_bytes /*associated_data_bytes*/,
                     bytes /*data_bytes*/, const_bytes /*tag_bytes*/, stand_in_token /*token*/)
        requires present<Defect, open_op>
    {}

    static void sign(executor_of<Defect, sign_op> /*completion_executor*/,
                     stand_in_keypair const& /*key_pair*/, stand_in_scheme /*signing_scheme*/,
                     const_bytes /*input_bytes*/, stand_in_token /*token*/)
        requires present<Defect, sign_op>
    {}

    static void verify(executor_of<Defect, verify_op> /*completion_executor*/,
                       stand_in_scheme /*signing_scheme*/, stand_in_policy /*verification_policy*/,
                       stand_in_signature /*signature*/, const_bytes /*input_bytes*/,
                       stand_in_public_key /*public_key*/, stand_in_token /*token*/)
        requires present<Defect, verify_op>
    {}

    static void agree(executor_of<Defect, agree_op> /*completion_executor*/,
                      stand_in_keypair const& /*key_pair*/,
                      stand_in_public_key const& /*peer_public_key*/, stand_in_token /*token*/)
        requires present<Defect, agree_op>
    {}

    static void export_secret(executor_of<Defect, export_op> /*completion_executor*/,
                              stand_in_keypair const& /*key_pair*/, stand_in_token /*token*/)
        requires present<Defect, export_op>
    {}
};

template <defect Defect>
struct async_satisfied {
    using engine = async_stand_in<Defect>;
    using executor = stand_in_executor;
    using token = stand_in_token;
    static constexpr bool value =
        backend::async_import<engine, stand_in_keypair, executor, token> &&
        backend::async_from_key<engine, stand_in_cipher, executor, token> &&
        backend::async_generate<engine, stand_in_keypair, executor, token> &&
        backend::async_seal<engine, stand_in_aead, executor, token> &&
        backend::async_open<engine, stand_in_aead, executor, token> &&
        backend::async_sign<engine, stand_in_keypair, stand_in_scheme, executor, token> &&
        backend::async_verify<engine, stand_in_scheme, stand_in_policy, stand_in_signature,
                              stand_in_public_key, executor, token> &&
        backend::async_agree<engine, stand_in_keypair, stand_in_public_key, executor, token> &&
        backend::async_export<engine, stand_in_keypair, executor, token>;
};

static_assert(backend_stand_in::rejects_every_absence<async_satisfied, from_secret_op, from_key_op,
                                                      generate_op, seal_op, open_op, sign_op,
                                                      verify_op, agree_op, export_op>);
static_assert(backend_stand_in::rejects_every_shape<
              async_satisfied, from_secret_op + executor_shape, from_key_op + executor_shape,
              generate_op + executor_shape, seal_op + executor_shape, open_op + executor_shape,
              sign_op + executor_shape, verify_op + executor_shape, agree_op + executor_shape,
              export_op + executor_shape>);

// An engine without asynchronous operations has none of the capabilities: a synchronous backend.
struct synchronous_engine {};

static_assert(!backend::async_generate<synchronous_engine, stand_in_keypair, stand_in_executor,
                                       stand_in_token>);

}  // namespace

int main() {
    return 0;
}
