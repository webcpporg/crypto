// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// The fuzz target of secp256k1's raw decoders (curves/secp256k1/formats.hpp): every input is
// decoded as a public key's point, compressed (33 bytes) and uncompressed (65 bytes), and as a key
// pair's secret key, a secret format, through crypto::decode, with no heap (the key pair's context
// from secp256k1_resource.hpp's blocks); what decodes encodes back to the same bytes, and the key
// pair's buffers are wiped (target.hpp's fuzz_decode); the default form decodes as the named form
// of the input's size.

#include "secp256k1_resource.hpp"
#include "target.hpp"

#include <webcpp/crypto/curves/secp256k1.hpp>
#include <webcpp/crypto/curves/secp256k1/formats.hpp>
#include <webcpp/crypto/formats.hpp>

#include <cstddef>
#include <cstdint>
#include <span>

namespace {

/**
 Checks that the default point form decodes as the named form of the input's size does: the same
 key, or a refusal by both, with the same error.

 @tparam Value The public key's type.
 @tparam Default The default form's format.
 @tparam Compressed The compressed form's format.
 @tparam Uncompressed The uncompressed form's format.
 @tparam Input The input's type.
 @param any_form The default form.
 @param compressed The compressed form.
 @param uncompressed The uncompressed form.
 @param input The fuzzer's input.
 @param compressed_size The size of the compressed form's encoding.
*/
template <class Value, class Default, class Compressed, class Uncompressed, class Input>
void same_as_named(Default const& any_form, Compressed const& compressed,
                   Uncompressed const& uncompressed, Input const& input,
                   std::size_t compressed_size) {
    auto const by_default = webcpp::crypto::decode<Value>(any_form, input);
    auto const by_name = input.size() == compressed_size
                             ? webcpp::crypto::decode<Value>(compressed, input)
                             : webcpp::crypto::decode<Value>(uncompressed, input);
    webcpp::crypto::test::fuzz_detail::expect(
        by_default.has_value() == by_name.has_value() &&
            (by_default ? *by_default == *by_name : by_default.error() == by_name.error()),
        "the default form decodes otherwise than the named one");
}

}  // namespace

// NOLINTNEXTLINE(readability-identifier-naming): libFuzzer's name for the target
extern "C" int LLVMFuzzerTestOneInput(std::uint8_t const* data, std::size_t size) {
    namespace formats = webcpp::crypto::formats;
    namespace secp = webcpp::crypto::curves::secp256k1;
    std::span<std::uint8_t const> const input{data, size};
    webcpp::crypto::test::lend_context_resource();
    webcpp::crypto::test::fuzz_decode<secp::public_key>(formats::raw(formats::compressed), input);
    webcpp::crypto::test::fuzz_decode<secp::public_key>(formats::raw(formats::uncompressed), input);
    same_as_named<secp::public_key>(
        formats::raw, formats::raw(formats::compressed), formats::raw(formats::uncompressed), input,
        formats::max_encoded_size<formats::raw_t<formats::compressed_t>, secp::public_key>);
    webcpp::crypto::test::fuzz_decode<secp::keypair>(formats::raw, input);
    return 0;
}
