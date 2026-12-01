// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// The fuzz target of hash's Base58Check, hash::formats::base58_with_checksum (hash's design D4:
// hash has no fuzz lane of its own, crypto's runs its target). Every input is a text decoded
// through codecs' buffer form into a stack buffer and into a codecs::secret_bytes<100>, the secret
// decode of a WIF key, with no heap: the two give the same bytes or the same error (a checksum
// that does not match, a text past the bound among them); what decodes encodes back to the same
// text, through the buffer form and as a secret into a stack buffer (a token of the target's own),
// with no heap. The input's first 100 bytes are
// also encoded with their checksum and their text checked alike, which must decode to them: the
// one way the fuzzer's inputs reach a valid checksum. After each text, every wipe secure's record
// holds, the secret decode's and codecs' secret scratch's, must have left only zero bytes.

#include "target.hpp"

#include <webcpp/codecs.hpp>
#include <webcpp/hash/base58_with_checksum.hpp>
#include <webcpp/secure/erase_secret.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string_view>

namespace {

namespace codecs = webcpp::codecs;
using format_type = webcpp::hash::formats::base58_with_checksum_t;
using webcpp::crypto::test::fuzz_allocations;
using webcpp::crypto::test::fuzz_detail::expect;

/** The format. */
constexpr format_type const& format = webcpp::hash::formats::base58_with_checksum;

/** The payload of a text, at most the format's bound, as the buffer form writes it. */
using payload_buffer = std::array<std::uint8_t, format_type::maximum_bytes>;

/**
 A token of the target's own (codecs' "A token of the program's own"), which makes the encode
 secret and writes its text into the caller's stack buffer: a secret encode of bytes whose size is
 not known at compile time, with no heap.
*/
class secret_into {
public:
    /** The size of the text written. */
    using result_type = std::size_t;
    /** A secret operation. */
    static constexpr bool secret = true;
    /** The longest text. */
    static constexpr std::size_t capacity = format_type::maximum_characters;

    /**
     The token over `text`.

     @param text Where the text is written.
    */
    explicit secret_into(std::span<char, capacity> text) noexcept : text_(text) {}

    /**
     The room for exactly the text.

     @param size The text's size, at most `capacity`.
     @return Its first character.
    */
    char* prepare(std::size_t size) noexcept {
        size_ = size;
        return text_.data();
    }

    /**
     The size of the text written.

     @return The size.
    */
    [[nodiscard]] result_type result() const noexcept { return size_; }

private:
    std::span<char, capacity> text_;
    std::size_t size_ = 0;
};

/**
 Checks `text`: its public decode into a stack buffer and its secret decode allocate nothing and
 agree; what decodes encodes back to `text`, publicly into a stack buffer and as a secret,
 allocating nothing.

 @param text The text.
 @param payload Where its public decode is written.
 @return The size of the payload decoded, or the decode's error.
*/
codecs::result<std::size_t> check_text(std::string_view text, payload_buffer& payload) {
    std::size_t const before = fuzz_allocations();
    codecs::result<std::size_t> const written = codecs::decode(format, text, std::span{payload});
    auto const secret =
        codecs::decode<codecs::secret_bytes<format_type::maximum_bytes>>(format, text);
    expect(fuzz_allocations() == before, "the decode allocated");
    expect(written.has_value() == secret.has_value(),
           "the secret decode's verdict differs from the public decode's");
    if (!written) {
        expect(written.error() == secret.error(),
               "the secret decode's error differs from the public decode's");
        return written;
    }
    std::span<std::uint8_t const> const bytes = std::span{payload}.first(*written);
    expect(std::ranges::equal(bytes, secret->view()),
           "the secret decode's bytes differ from the public decode's");

    std::array<char, format_type::maximum_characters> encoded{};
    std::size_t const before_encode = fuzz_allocations();
    codecs::result<std::size_t> const encoded_size =
        codecs::encode(format, bytes, std::span{encoded});
    std::array<char, format_type::maximum_characters> secret_text{};
    codecs::result<std::size_t> const secret_size =
        codecs::encode(format, secret->view(), secret_into{secret_text});
    expect(fuzz_allocations() == before_encode, "the encode allocated");
    expect(encoded_size.has_value(), "what decoded does not encode");
    expect(std::string_view{encoded.data(), *encoded_size} == text,
           "what decoded encodes to another text");
    expect(secret_size.has_value(), "what decoded does not encode as a secret");
    expect(std::string_view{secret_text.data(), *secret_size} == text,
           "what decoded encodes as a secret to another text");
    webcpp::secure::erase_secret(secret_text);
    return written;
}

}  // namespace

// NOLINTNEXTLINE(readability-identifier-naming): libFuzzer's name for the target
extern "C" int LLVMFuzzerTestOneInput(std::uint8_t const* data, std::size_t size) {
    std::span<std::uint8_t const> const input{data, size};
    payload_buffer payload{};
    static_cast<void>(
        check_text({reinterpret_cast<char const*>(input.data()), input.size()}, payload));
    expect(webcpp::crypto::test::fuzz_wipes(0).not_zero == 0,
           "a wipe of the input's text left a byte not zero");

    std::span<std::uint8_t const> const kept =
        input.first(std::min(input.size(), format_type::maximum_bytes));
    std::array<char, format_type::maximum_characters> text{};
    codecs::result<std::size_t> const text_size = codecs::encode(format, kept, std::span{text});
    expect(text_size.has_value(), "the input's first bytes do not encode");
    codecs::result<std::size_t> const decoded = check_text({text.data(), *text_size}, payload);
    expect(decoded.has_value(), "the text of the input's first bytes does not decode");
    expect(std::ranges::equal(std::span{payload}.first(*decoded), kept),
           "the text of the input's first bytes decodes to other bytes");
    expect(webcpp::crypto::test::fuzz_wipes(0).not_zero == 0,
           "a wipe of the first bytes' text left a byte not zero");
    return 0;
}
