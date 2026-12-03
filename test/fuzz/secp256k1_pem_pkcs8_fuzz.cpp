// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// The fuzz target of secp256k1's PEM of a PKCS#8 (curves/secp256k1/formats.hpp): every input is a
// text decoded in place through codecs::decode, codecs' over, a secret format, with no heap (the
// key pair's context from secp256k1_resource.hpp's blocks); what decodes encodes back to the text's
// lines as the armor writes them, and codecs' intermediate, the payload's bytes, is wiped on every
// path within the PKCS#8's decode bound, none made past it, input_too_long (target.hpp's
// fuzz_decode). The key pair's decode with a memory resource, a second implementation of the same
// decode, gives what codecs::decode gives, the same key or the same error, its context from blocks
// of the target's own and nothing from the heap, every buffer it wiped left zero.

#include "secp256k1_resource.hpp"
#include "target.hpp"

#include <webcpp/crypto/curves/secp256k1.hpp>
#include <webcpp/crypto/curves/secp256k1/formats.hpp>
#include <webcpp/crypto/formats.hpp>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string_view>

// NOLINTNEXTLINE(readability-identifier-naming): libFuzzer's name for the target
extern "C" int LLVMFuzzerTestOneInput(std::uint8_t const* data, std::size_t size) {
    namespace formats = webcpp::crypto::formats;
    namespace secp = webcpp::crypto::curves::secp256k1;
    std::span<std::uint8_t const> const input{data, size};
    webcpp::crypto::test::lend_context_resource();
    webcpp::crypto::test::fuzz_decode<secp::keypair>(formats::pem(formats::pkcs8), input);

    using webcpp::crypto::test::fuzz_allocations;
    using webcpp::crypto::test::fuzz_detail::expect;
    using webcpp::crypto::test::fuzz_detail::expect_wiped;
    static webcpp::crypto::test::fuzz_context_resource member_resource;
    std::string_view const text{reinterpret_cast<char const*>(input.data()), input.size()};
    auto const by_verb = webcpp::codecs::decode<secp::keypair>(formats::pem(formats::pkcs8), text);
    expect_wiped("codecs::decode left a buffer not wiped");
    std::size_t const before = fuzz_allocations();
    auto const by_member =
        secp::keypair::decode(formats::pem(formats::pkcs8), text, &member_resource);
    expect(fuzz_allocations() == before, "the resource member allocated");
    expect_wiped("the resource member left a buffer not wiped");
    expect(by_member.has_value() == by_verb.has_value(),
           "the resource member and codecs::decode disagree on success");
    if (by_member && by_verb) {
        auto const member_secret = by_member->secret();
        auto const verb_secret = by_verb->secret();
        expect(member_secret.has_value() && verb_secret.has_value() &&
                   std::ranges::equal(member_secret->bytes(), verb_secret->bytes()),
               "the resource member decoded another key than codecs::decode");
    } else if (!by_member && !by_verb) {
        expect(by_member.error() == by_verb.error(),
               "the resource member gave another error than codecs::decode");
    }
    expect_wiped("a secret compared left a buffer not wiped");
    return 0;
}
