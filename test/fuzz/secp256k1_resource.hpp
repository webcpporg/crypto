// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// The memory a secp256k1 key pair a fuzz target decodes takes its signing context from: a key
// pair's value codecs make it with from_secret's default resource, std::pmr::get_default_resource()
// (curves/secp256k1/formats.hpp), which a target sets, once, to two blocks of its own, so that the
// decode allocates nothing from the heap, as target.hpp's fuzz_decode requires, and a block not
// given back, or a third asked for, ends the program.

#ifndef WEBCPP_CRYPTO_TEST_FUZZ_SECP256K1_RESOURCE_HPP
#define WEBCPP_CRYPTO_TEST_FUZZ_SECP256K1_RESOURCE_HPP

#include "target.hpp"

#include "../support/default_resource.hpp"

namespace webcpp::crypto::test {

/** A fault of the blocks: the fuzz target's mismatch, which ends the program by a trap. */
struct fuzz_resource_fault {
    /**
     Reports `what` and ends the program.

     @param what The fault.
    */
    [[noreturn]] static void fail(char const* what) noexcept { fuzz_detail::mismatch(what); }
};

/** Two blocks, each a key pair's signing context (support/default_resource.hpp). */
using fuzz_context_resource = ::webcpp::test::block_resource<2, fuzz_resource_fault>;

/**
 Makes the program's default memory resource a fuzz_context_resource, at its first call, until the
 program ends.
*/
inline void lend_context_resource() noexcept {
    static fuzz_context_resource resource;
    static ::webcpp::test::lent_default_resource const lending{resource};
}

}  // namespace webcpp::crypto::test

#endif  // WEBCPP_CRYPTO_TEST_FUZZ_SECP256K1_RESOURCE_HPP
