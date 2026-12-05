// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// The asynchronous capability concepts of detail::backend (backend-concepts design D4, D6): a
// stand-in `async_engine` (support/backend_stand_in.hpp's defect selector) satisfies every concept
// when complete, and fails them with any one operation missing or any one parameter of another
// shape than `async.hpp`'s call accepts: another executor type, the executor or a key pair, a
// public key, a signature, a scheme or a policy taken by mutable reference (the call passes const
// lvalues), the AEAD taken by rvalue reference (the call passes it as a mutable lvalue), another
// token type, a fixed-extent view where the call passes a dynamic one, and a from_secret, from_key
// or generate that is not a member template. The concepts constrain neither noexcept nor the
// result, both the completion token's. No backend ships an asynchronous engine; task 2.3's
// test-only opaque backend asserts them on a real one.

#include "support/backend_stand_in.hpp"

#include <webcpp/crypto/detail/backend/asynchronous.hpp>

namespace backend = webcpp::crypto::detail::backend;

namespace {

using backend_stand_in::bytes;
using backend_stand_in::const_bytes;
using backend_stand_in::defect;
using backend_stand_in::fixed_input;
using backend_stand_in::fixed_output;
using backend_stand_in::present;
using backend_stand_in::shape_of;

/** The executor the program gives. */
struct stand_in_executor {};

/** An executor the program does not give. */
struct other_executor {};

/** The completion token, taken by value. */
struct stand_in_token {};

/** A token the program does not give. */
struct other_token {};

/** The public types the operations take. */
struct stand_in_keypair {};

struct stand_in_cipher {};

struct stand_in_aead {};

struct stand_in_scheme {};

struct stand_in_policy {};

struct stand_in_signature {};

struct stand_in_public_key {};

inline constexpr int from_secret_op = backend_stand_in::first_op;
inline constexpr int from_key_op = from_secret_op + 1;
inline constexpr int generate_op = from_key_op + 1;
inline constexpr int seal_op = generate_op + 1;
inline constexpr int open_op = seal_op + 1;
inline constexpr int sign_op = open_op + 1;
inline constexpr int verify_op = sign_op + 1;
inline constexpr int agree_op = verify_op + 1;

/** The number of operation `Operation`'s parameter shape `Parameter`, apart from operations'. */
template <int Operation, int Parameter>
inline constexpr int shape = 100 + (Operation * 10) + Parameter;

/** The executor of another type. */
inline constexpr int other_executor_shape = 0;
/** The executor by mutable reference. */
inline constexpr int mutable_executor_shape = 1;
/** The token of another type. */
inline constexpr int token_shape = 2;
/** The operation's first object (a key pair, the AEAD, a scheme) or view. */
inline constexpr int first_shape = 3;
/** Not a member template. */
inline constexpr int template_shape = 4;
/** The operation's further parameters, from this one. */
inline constexpr int next_shape = 5;

/** Operation `Operation`'s parameter `Parameter`: `Right`, or `Wrong` under its defect. */
template <defect Defect, int Operation, int Parameter, class Right, class Wrong>
using parameter_of = shape_of<Defect, shape<Operation, Parameter>, Right, Wrong>;

/** The executor operation `Operation` takes, or one of the two wrong ones under their defects. */
template <defect Defect, int Operation>
using executor_of = parameter_of<Defect, Operation, other_executor_shape,
                                 parameter_of<Defect, Operation, mutable_executor_shape,
                                              stand_in_executor const&, stand_in_executor&>,
                                 other_executor const&>;

/** The token operation `Operation` takes, or another type under its defect. */
template <defect Defect, int Operation>
using token_of = parameter_of<Defect, Operation, token_shape, stand_in_token, other_token>;

/** A view operation `Operation` reads at `Parameter`, or a fixed one under its defect. */
template <defect Defect, int Operation, int Parameter>
using input_of = parameter_of<Defect, Operation, Parameter, const_bytes, fixed_input<1>>;

/** Whether operation `Operation` is a member template under `Defect`. */
template <defect Defect, int Operation>
inline constexpr bool member_template = Defect.target != shape<Operation, template_shape> ||
                                        Defect.kind != backend_stand_in::flaw::wrong_shape;

template <defect Defect>
struct async_stand_in {
    template <class Keypair>
    static void from_secret(executor_of<Defect, from_secret_op> /*completion_executor*/,
                            input_of<Defect, from_secret_op, first_shape> /*secret_bytes*/,
                            token_of<Defect, from_secret_op> /*token*/)
        requires present<Defect, from_secret_op> && member_template<Defect, from_secret_op>
    {}

    static void from_secret(stand_in_executor const& /*completion_executor*/,
                            const_bytes /*secret_bytes*/, stand_in_token /*token*/)
        requires present<Defect, from_secret_op> && (!member_template<Defect, from_secret_op>)
    {}

    template <class Cipher>
    static void from_key(executor_of<Defect, from_key_op> /*completion_executor*/,
                         input_of<Defect, from_key_op, first_shape> /*key_bytes*/,
                         token_of<Defect, from_key_op> /*token*/)
        requires present<Defect, from_key_op> && member_template<Defect, from_key_op>
    {}

    static void from_key(stand_in_executor const& /*completion_executor*/,
                         const_bytes /*key_bytes*/, stand_in_token /*token*/)
        requires present<Defect, from_key_op> && (!member_template<Defect, from_key_op>)
    {}

    template <class Keypair>
    static void generate(executor_of<Defect, generate_op> /*completion_executor*/,
                         token_of<Defect, generate_op> /*token*/)
        requires present<Defect, generate_op> && member_template<Defect, generate_op>
    {}

    static void generate(stand_in_executor const& /*completion_executor*/, stand_in_token /*token*/)
        requires present<Defect, generate_op> && (!member_template<Defect, generate_op>)
    {}

    static void seal(
        executor_of<Defect, seal_op> /*completion_executor*/,
        parameter_of<Defect, seal_op, first_shape, stand_in_aead&, stand_in_aead&&> /*aead*/,
        input_of<Defect, seal_op, next_shape> /*nonce_bytes*/,
        input_of<Defect, seal_op, next_shape + 1> /*associated_data_bytes*/,
        parameter_of<Defect, seal_op, next_shape + 2, bytes, fixed_output<1>> /*data_bytes*/,
        token_of<Defect, seal_op> /*token*/)
        requires present<Defect, seal_op>
    {}

    static void open(
        executor_of<Defect, open_op> /*completion_executor*/,
        parameter_of<Defect, open_op, first_shape, stand_in_aead&, stand_in_aead&&> /*aead*/,
        input_of<Defect, open_op, next_shape> /*nonce_bytes*/,
        input_of<Defect, open_op, next_shape + 1> /*associated_data_bytes*/,
        parameter_of<Defect, open_op, next_shape + 2, bytes, fixed_output<1>> /*data_bytes*/,
        input_of<Defect, open_op, next_shape + 3> /*tag_bytes*/,
        token_of<Defect, open_op> /*token*/)
        requires present<Defect, open_op>
    {}

    static void sign(executor_of<Defect, sign_op> /*completion_executor*/,
                     parameter_of<Defect, sign_op, first_shape, stand_in_keypair const&,
                                  stand_in_keypair&> /*key_pair*/,
                     parameter_of<Defect, sign_op, next_shape, stand_in_scheme,
                                  stand_in_scheme&> /*signing_scheme*/,
                     input_of<Defect, sign_op, next_shape + 1> /*input_bytes*/,
                     token_of<Defect, sign_op> /*token*/)
        requires present<Defect, sign_op>
    {}

    static void verify(executor_of<Defect, verify_op> /*completion_executor*/,
                       parameter_of<Defect, verify_op, first_shape, stand_in_scheme,
                                    stand_in_scheme&> /*signing_scheme*/,
                       parameter_of<Defect, verify_op, next_shape, stand_in_policy,
                                    stand_in_policy&> /*verification_policy*/,
                       parameter_of<Defect, verify_op, next_shape + 1, stand_in_signature const&,
                                    stand_in_signature&> /*signature*/,
                       input_of<Defect, verify_op, next_shape + 2> /*input_bytes*/,
                       parameter_of<Defect, verify_op, next_shape + 3, stand_in_public_key,
                                    stand_in_public_key&> /*public_key*/,
                       token_of<Defect, verify_op> /*token*/)
        requires present<Defect, verify_op>
    {}

    static void agree(executor_of<Defect, agree_op> /*completion_executor*/,
                      parameter_of<Defect, agree_op, first_shape, stand_in_keypair const&,
                                   stand_in_keypair&> /*key_pair*/,
                      parameter_of<Defect, agree_op, next_shape, stand_in_public_key const&,
                                   stand_in_public_key&> /*peer_public_key*/,
                      token_of<Defect, agree_op> /*token*/)
        requires present<Defect, agree_op>
    {}
};

template <defect Defect>
struct async_satisfied {
    using engine = async_stand_in<Defect>;
    using executor = stand_in_executor;
    using token = stand_in_token;
    static constexpr bool value =
        backend::async_import_secret<engine, stand_in_keypair, executor, token> &&
        backend::async_import_key<engine, stand_in_cipher, executor, token> &&
        backend::async_generate<engine, stand_in_keypair, executor, token> &&
        backend::async_seal<engine, stand_in_aead, executor, token> &&
        backend::async_open<engine, stand_in_aead, executor, token> &&
        backend::async_sign<engine, stand_in_keypair, stand_in_scheme, executor, token> &&
        backend::async_verify<engine, stand_in_scheme, stand_in_policy, stand_in_signature,
                              stand_in_public_key, executor, token> &&
        backend::async_agree<engine, stand_in_keypair, stand_in_public_key, executor, token>;
};

static_assert(backend_stand_in::rejects_every_absence<async_satisfied, from_secret_op, from_key_op,
                                                      generate_op, seal_op, open_op, sign_op,
                                                      verify_op, agree_op>);

/** The executor's and the token's shapes, which every operation has. */
template <int... Operations>
inline constexpr bool rejects_every_executor_and_token =
    (backend_stand_in::rejects_every_shape<async_satisfied, shape<Operations, other_executor_shape>,
                                           shape<Operations, mutable_executor_shape>,
                                           shape<Operations, token_shape>> &&
     ...);

static_assert(rejects_every_executor_and_token<from_secret_op, from_key_op, generate_op, seal_op,
                                               open_op, sign_op, verify_op, agree_op>);

// The member templates and the views of from_secret and from_key.
static_assert(backend_stand_in::rejects_every_shape<
              async_satisfied, shape<from_secret_op, template_shape>,
              shape<from_key_op, template_shape>, shape<generate_op, template_shape>,
              shape<from_secret_op, first_shape>, shape<from_key_op, first_shape>>);

// The AEAD and the views of seal and open.
static_assert(
    backend_stand_in::rejects_every_shape<
        async_satisfied, shape<seal_op, first_shape>, shape<seal_op, next_shape>,
        shape<seal_op, next_shape + 1>, shape<seal_op, next_shape + 2>, shape<open_op, first_shape>,
        shape<open_op, next_shape>, shape<open_op, next_shape + 1>, shape<open_op, next_shape + 2>,
        shape<open_op, next_shape + 3>>);

// The key pair, the scheme, the policy, the signature, the public keys and the input views of
// sign, verify and agree.
static_assert(backend_stand_in::rejects_every_shape<
              async_satisfied, shape<sign_op, first_shape>, shape<sign_op, next_shape>,
              shape<sign_op, next_shape + 1>, shape<verify_op, first_shape>,
              shape<verify_op, next_shape>, shape<verify_op, next_shape + 1>,
              shape<verify_op, next_shape + 2>, shape<verify_op, next_shape + 3>,
              shape<agree_op, first_shape>, shape<agree_op, next_shape>>);

// An engine without asynchronous operations has none of the capabilities: a synchronous backend.
struct synchronous_engine {};

static_assert(!backend::async_generate<synchronous_engine, stand_in_keypair, stand_in_executor,
                                       stand_in_token>);

}  // namespace

int main() {
    return 0;
}
