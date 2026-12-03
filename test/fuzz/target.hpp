// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// The checks of the own lane fuzz (design R33, the spec's "Formats: every decoder is fuzzed"),
// which every target's LLVMFuzzerTestOneInput calls, on webcpp::codecs' model (its
// test/fuzz/target.hpp). An input is the decoder's input as is: bytes for a binary format, a text
// for a PEM. fuzz_decode decodes it through crypto::decode, with no heap counted, and what decodes
// is encoded again through crypto::encode, with no heap counted, which must give the input back: a
// binary format its bytes, a PEM its text with each carriage return before a line feed removed and
// a final line feed added, the lines as the armor writes them (codecs' armor takes both line ends
// and no final one, and writes line feeds). For a secret format (a secret value codec, or a secret
// value), every wipe secure's record holds must have left only zero bytes, and a PEM's decode
// through codecs' over must have wiped its intermediate, the payload's bytes, when the armor reads
// the text and the payload is within the inner format's decode bound, on success and on the value
// codec's refusal, and must have made none for a payload past the bound (codecs' input_too_long).
// A mismatch prints what failed and ends the program by a trap, which libFuzzer reports with the
// input and the replay with the test's failure. same_as_named checks a public key's default point
// form against the named form of the input's size, and same_as_named_text a PEM's against both
// named forms, for the targets of curves with point forms.
//
// The heap is counted by fuzz_allocations, which this header declares and each program defines
// once: the replay, on every lane, through support/counting.hpp's replaced allocation functions
// (support/fuzz_replay_main.cpp), and the libFuzzer build, whose sanitizer owns the allocator,
// through the sanitizer's malloc hooks (libfuzzer_hooks.cpp). secure's wipes are recorded by
// support/wipe_record.hpp, which fuzz_wipes.cpp includes once in every program, and read through
// fuzz_wipes.

#ifndef WEBCPP_CRYPTO_TEST_FUZZ_TARGET_HPP
#define WEBCPP_CRYPTO_TEST_FUZZ_TARGET_HPP

#include <webcpp/codecs.hpp>
#include <webcpp/codecs/armor.hpp>
#include <webcpp/crypto/formats.hpp>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

/**
 The fuzz target, libFuzzer's entry point, which each `<name>_fuzz.cpp` defines and the replay
 calls (support/fuzz_replay_main.cpp).

 @param data The input's first byte.
 @param size The input's size.
 @return 0, as libFuzzer asks.
*/
// NOLINTNEXTLINE(readability-identifier-naming): libFuzzer's name for the target
extern "C" int LLVMFuzzerTestOneInput(std::uint8_t const* data, std::size_t size);

namespace webcpp::crypto::test {

/**
 The allocations counted so far, through the global operator new and the C library, by the
 program's one definition: support/fuzz_replay_main.cpp's or libfuzzer_hooks.cpp's.

 @return The count, which only grows.
*/
std::size_t fuzz_allocations() noexcept;

/** What secure's wipe record held, read by fuzz_wipes. */
struct fuzz_wipe_summary {
    /** The wipes recorded. */
    std::size_t count = 0;
    /** Those that found a byte that was not zero after the wipe. */
    std::size_t not_zero = 0;
    /** Those of the size asked about, among the wipes the record kept. */
    std::size_t of_size = 0;
    /** Whether the record kept every wipe: it holds a fixed number. */
    bool all_kept = true;
};

/**
 Reads secure's wipe record since the last call, and clears it, allocating nothing: the
 program's one definition, fuzz_wipes.cpp's, over support/wipe_record.hpp.

 @param size The size of the wipes to count.
 @return What the record held.
*/
fuzz_wipe_summary fuzz_wipes(std::size_t size) noexcept;

namespace fuzz_detail {

/**
 Prints what failed and ends the program, by a trap where the compiler has one.

 @param what The check that failed.
*/
[[noreturn]] inline void mismatch(char const* what) noexcept {
    // The program ends here: a failure to print changes nothing of that.
    static_cast<void>(std::fprintf(stderr, "fuzz: %s\n", what));
    static_cast<void>(std::fflush(stderr));
#if defined(__GNUC__) || defined(__clang__)
    __builtin_trap();
#else
    std::abort();
#endif
}

/**
 Ends the program, naming `what`, unless `holds`.

 @param holds The check's verdict.
 @param what The check.
*/
inline void expect(bool holds, char const* what) noexcept {
    if (!holds) {
        mismatch(what);
    }
}

/**
 Whether the text encode wrote equals `original` with each carriage return before a line feed
 removed and a line feed added at its end when it has none: the lines as the armor writes them.
 Compared in place, allocating nothing.

 @param encoded The text encode wrote.
 @param original The text that decoded.
 @return Whether they are equal.
*/
[[nodiscard]] inline bool same_lines(std::string_view encoded, std::string_view original) noexcept {
    std::size_t at = 0;
    for (std::size_t index = 0; index < original.size(); ++index) {
        if (original[index] == '\r' && index + 1 < original.size() && original[index + 1] == '\n') {
            continue;
        }
        if (at == encoded.size() || encoded[at] != original[index]) {
            return false;
        }
        ++at;
    }
    if (!original.ends_with('\n')) {
        if (at == encoded.size() || encoded[at] != '\n') {
            return false;
        }
        ++at;
    }
    return at == encoded.size();
}

/** The parts of a format: whether it is a PEM, and the format its payload is in. */
template <class Format>
struct format_parts {
    /** Not a PEM. */
    static constexpr bool pem = false;
    /** The format itself. */
    using inner = Format;
};

/** A PEM, over `Inner`. */
template <class Inner>
struct format_parts<formats::pem_t<Inner>> {
    /** A PEM. */
    static constexpr bool pem = true;
    /** The DER format inside the armor. */
    using inner = Inner;
};

/**
 Checks secure's wipe record after a secret call: every wipe left only zero bytes and was kept.

 @param what The call, for the message.
*/
inline void expect_wiped(char const* what) noexcept {
    fuzz_wipe_summary const wipes = fuzz_wipes(0);
    expect(wipes.all_kept, what);
    expect(wipes.not_zero == 0, what);
}

/**
 Checks secure's wipe record after a secret PEM's decode whose payload is within its bound: every
 wipe left only zero bytes and was kept, and the wipes of the payload's size are those of the same
 decode of a reference text of another size within the bound, the armor's own state (a fixed size,
 which a payload's may equal), and one more, the intermediate that held the payload.

 @param payload_size The payload's size.
 @param reference_count The wipes of that size the reference decode made.
 @param what The call, for the message.
*/
inline void expect_intermediate_wiped(std::size_t payload_size, std::size_t reference_count,
                                      char const* what) noexcept {
    fuzz_wipe_summary const wipes = fuzz_wipes(payload_size);
    expect(wipes.all_kept, what);
    expect(wipes.not_zero == 0, what);
    expect(wipes.of_size == reference_count + 1, what);
}

/**
 Checks secure's wipe record after a secret PEM's decode refused for a payload past its bound:
 every wipe left only zero bytes and was kept, and the wipes of the payload's size are those of
 the same decode of a reference text past the bound, the armor's own state (a fixed size, which
 a payload's may equal), so no intermediate held the payload.

 @param payload_size The payload's size.
 @param reference_count The wipes of that size the reference decode made.
 @param what The call, for the message.
*/
inline void expect_no_intermediate(std::size_t payload_size, std::size_t reference_count,
                                   char const* what) noexcept {
    fuzz_wipe_summary const wipes = fuzz_wipes(payload_size);
    expect(wipes.all_kept, what);
    expect(wipes.not_zero == 0, what);
    expect(wipes.of_size == reference_count, what);
}

/**
 A PEM text of `Inner` whose payload is `size` zero bytes (onto the heap: called outside the counted
 region).

 @tparam Inner The PEM's inner format.
 @param size The payload's size.
 @return The text.
*/
template <class Inner>
std::string pem_text_of_size(std::size_t size) {
    std::vector<std::uint8_t> const payload(size);
    auto const text =
        codecs::encode(codecs::formats::armor(crypto::detail::pem_label<Inner>::value), payload,
                       codecs::tokens::return_string);
    expect(text.has_value(), "the reference text does not encode");
    return text ? *text : std::string{};
}

/**
 The wipes of `payload_size` bytes that a secret PEM's decode of a reference text makes beside an
 intermediate of the payload: for a payload past the bound, a text one byte past it, which makes
 no intermediate; for one within it, a text of another size within it, whose intermediate is of
 its own size. Either counts the armor's own state's wipes of that size alone.

 @tparam Value The value's type.
 @tparam Format The PEM format's type.
 @param format The format.
 @param payload_size The size of the wipes to count, the payload's, more than 0.
 @return How many wipes of that size the reference decode made.
*/
template <class Value, class Format>
std::size_t reference_wipes(Format const& format, std::size_t payload_size) {
    using inner = format_parts<Format>::inner;
    constexpr std::size_t bound = formats::max_decode_input_size<inner, Value>;
    bool const past_bound = payload_size > bound;
    std::size_t const other_within = payload_size > 1 ? payload_size - 1 : 2;
    // Zero bytes are no DER of a key: every reference decode is refused.
    std::string const reference = pem_text_of_size<inner>(past_bound ? bound + 1 : other_within);
    auto const refused = crypto::decode<Value>(format, std::string_view{reference});
    expect(!refused && (!past_bound || refused.error() == codecs::error::input_too_long),
           "the reference text decodes, or past the bound is not input_too_long");
    fuzz_wipe_summary const wipes = fuzz_wipes(payload_size);
    expect(wipes.not_zero == 0, "a wipe left a byte not zero");
    return wipes.of_size;
}

/**
 Reads secure's wipe record before a decode, `Secret`'s alone: every wipe since the last check
 (the previous input's values', the payload's read) left zero bytes; then, for a PEM whose armor
 reads the text, the wipes of the payload's size that a reference text makes beside an
 intermediate of the payload (`reference_wipes`).

 @tparam Value The value's type.
 @tparam Secret Whether the decode is secret.
 @tparam Format The format's type.
 @param format The format.
 @param payload_size The PEM's payload's size, none when the armor refuses the text or for
 another format.
 @return The reference's wipes of the payload's size; 0 when none is read.
*/
template <class Value, bool Secret, class Format>
std::size_t wipes_before_decode(Format const& format, std::optional<std::size_t> payload_size) {
    if constexpr (Secret) {
        expect(fuzz_wipes(0).not_zero == 0, "a wipe left a byte not zero");
        if constexpr (format_parts<Format>::pem) {
            if (payload_size && *payload_size != 0) {
                return reference_wipes<Value>(format, *payload_size);
            }
        }
    }
    return 0;
}

/**
 Checks secure's wipe record after a secret decode: a PEM's intermediate, the payload's bytes, wiped
 once when the payload is within the bound, none made past it; every wipe leaving zero bytes.

 @param payload_size The PEM's payload's size, none when the armor refuses the text or for
 another format.
 @param bound The inner format's decode bound.
 @param reference_count The reference's wipes of the payload's size.
*/
inline void expect_decode_wipes(std::optional<std::size_t> payload_size, std::size_t bound,
                                std::size_t reference_count) noexcept {
    if (payload_size && *payload_size > bound) {
        expect_no_intermediate(*payload_size, reference_count,
                               "the decode made an intermediate past the bound");
    } else if (payload_size && *payload_size != 0) {
        expect_intermediate_wiped(*payload_size, reference_count,
                                  "the decode left its intermediate not wiped");
    } else {
        expect_wiped("the decode left a buffer not wiped");
    }
}

/**
 Whether the value codec of `Format` and `Value` is secret: it states `secret`, and it is true.

 @tparam Format The format's type.
 @tparam Value The value's type.
*/
template <class Format, class Value>
inline constexpr bool value_codec_secret =
    requires { requires static_cast<bool>(codecs::value_codec<Format, Value>::secret); };

/**
 The size of the payload of the PEM `text` of `Inner`, read with `Inner`'s label by codecs' armor
 (onto the heap: called outside the counted region), or none when the armor refuses the text.

 @tparam Inner The PEM's inner format.
 @param text The text.
 @return The payload's size, or none.
*/
template <class Inner>
std::optional<std::size_t> pem_payload_size(std::string_view text) {
    auto const payload =
        codecs::decode(codecs::formats::armor(crypto::detail::pem_label<Inner>::value), text);
    if (!payload) {
        return std::nullopt;
    }
    return payload->size();
}

}  // namespace fuzz_detail

/**
 Checks a decoder of crypto's on a fuzzer's input: `crypto::decode<Value>(format, input)`, the
 input read as a text for a PEM and as bytes otherwise, allocates nothing; what decodes encodes
 back through `crypto::encode(format, value)`, allocating nothing, to the input (a PEM to its lines
 as the armor writes them); for a secret format every wipe leaves zero bytes, and a PEM's decode
 wipes codecs' intermediate, the payload's bytes, when the armor reads the text and the payload is
 within the inner format's decode bound, and makes none for a payload past it.

 @tparam Value The value's type.
 @tparam Format The format's type.
 @param format The format.
 @param input The fuzzer's input.
*/
template <class Value, class Format>
void fuzz_decode(Format format, std::span<std::uint8_t const> input) {
    using fuzz_detail::expect;
    using parts = fuzz_detail::format_parts<Format>;
    constexpr bool secret =
        fuzz_detail::value_codec_secret<typename parts::inner, Value> || codecs::is_secret_v<Value>;
    std::string_view const text{reinterpret_cast<char const*>(input.data()), input.size()};
    // The payload a PEM holds, read before the counted region (the armor's heap form).
    std::optional<std::size_t> payload_size;
    if constexpr (parts::pem) {
        payload_size = fuzz_detail::pem_payload_size<typename parts::inner>(text);
    }
    constexpr std::size_t bound = formats::max_decode_input_size<typename parts::inner, Value>;
    bool const past_bound = payload_size.has_value() && *payload_size > bound;
    // The wipes before the decode, and those a decode past the bound makes with no intermediate.
    std::size_t const reference_count =
        fuzz_detail::wipes_before_decode<Value, secret>(format, payload_size);

    std::size_t const before = fuzz_allocations();
    auto const decoded = [&] {
        if constexpr (parts::pem) {
            return crypto::decode<Value>(format, text);
        } else {
            return crypto::decode<Value>(format, input);
        }
    }();
    expect(fuzz_allocations() == before, "the decode allocated");
    // An input past the bound, the payload of a PEM the armor reads, is codecs' input_too_long.
    bool const input_past_bound = parts::pem ? past_bound : input.size() > bound;
    expect(!input_past_bound || (!decoded && decoded.error() == codecs::error::input_too_long),
           "an input past the bound is not input_too_long");
    if constexpr (secret) {
        fuzz_detail::expect_decode_wipes(payload_size, bound, reference_count);
    }
    if (!decoded) {
        return;
    }

    std::size_t const before_encode = fuzz_allocations();
    auto const encoded = crypto::encode(format, *decoded);
    expect(fuzz_allocations() == before_encode, "the encode allocated");
    expect(encoded.has_value(), "what decoded does not encode");
    if constexpr (parts::pem) {
        expect(fuzz_detail::same_lines(encoded->view(), text),
               "what decoded encodes to another text than its lines");
    } else {
        expect(std::ranges::equal(encoded->view(), input),
               "what decoded encodes to other bytes than the input");
    }
    if constexpr (secret) {
        fuzz_detail::expect_wiped("the encode left a buffer not wiped");
    }
}

/**
 Checks that a public key's default point form decodes as the named form of the input's size
 does: the same key, or a refusal by both, with the same error (design R1).

 @tparam Value The public key's type.
 @tparam Default The default form's format.
 @tparam Compressed The compressed form's format.
 @tparam Uncompressed The uncompressed form's format.
 @param any_form The default form.
 @param compressed The compressed form.
 @param uncompressed The uncompressed form.
 @param input The fuzzer's input.
 @param compressed_size The size of the compressed form's encoding.
*/
template <class Value, class Default, class Compressed, class Uncompressed>
void same_as_named(Default const& any_form, Compressed const& compressed,
                   Uncompressed const& uncompressed, std::span<std::uint8_t const> input,
                   std::size_t compressed_size) {
    auto const by_default = crypto::decode<Value>(any_form, input);
    auto const by_name = input.size() == compressed_size
                             ? crypto::decode<Value>(compressed, input)
                             : crypto::decode<Value>(uncompressed, input);
    fuzz_detail::expect(
        by_default.has_value() == by_name.has_value() &&
            (by_default ? *by_default == *by_name : by_default.error() == by_name.error()),
        "the default form decodes otherwise than the named one");
}

/**
 Checks that a public key's default point form decodes a PEM text as the named forms do (design
 R1): a text's size names no form, so the default gives the key the named form that decodes the
 text gives, or, refused, the error the uncompressed form gives, whose decode bound is the
 default's: the armor's own, the SPKI's invalid_encoding, or codecs' input_too_long past the bound.
 The compressed form gives that error too, but for a payload past its own, shorter, bound, which
 is its input_too_long.

 @tparam Value The public key's type.
 @tparam Default The default form's PEM format.
 @tparam Compressed The compressed form's PEM format.
 @tparam Uncompressed The uncompressed form's PEM format.
 @param any_form The default form.
 @param compressed The compressed form.
 @param uncompressed The uncompressed form.
 @param input The fuzzer's input, the text's characters.
*/
template <class Value, class Default, class Compressed, class Uncompressed>
void same_as_named_text(Default const& any_form, Compressed const& compressed,
                        Uncompressed const& uncompressed, std::span<std::uint8_t const> input) {
    using compressed_inner = fuzz_detail::format_parts<Compressed>::inner;
    using default_inner = fuzz_detail::format_parts<Default>::inner;
    using uncompressed_inner = fuzz_detail::format_parts<Uncompressed>::inner;
    static_assert(formats::max_decode_input_size<default_inner, Value> ==
                  formats::max_decode_input_size<uncompressed_inner, Value>);
    // The input's bytes are the text's characters.
    std::string_view const text{reinterpret_cast<char const*>(input.data()), input.size()};
    auto const by_default = crypto::decode<Value>(any_form, text);
    auto const by_compressed = crypto::decode<Value>(compressed, text);
    auto const by_uncompressed = crypto::decode<Value>(uncompressed, text);
    auto const& by_name = by_compressed ? by_compressed : by_uncompressed;
    std::optional<std::size_t> const payload_size =
        fuzz_detail::pem_payload_size<compressed_inner>(text);
    bool const past_compressed_bound =
        payload_size.has_value() &&
        *payload_size > formats::max_decode_input_size<compressed_inner, Value>;
    bool const compressed_agrees =
        past_compressed_bound
            ? !by_compressed && by_compressed.error() == codecs::error::input_too_long
            : by_default.has_value() || by_default.error() == by_compressed.error();
    fuzz_detail::expect(by_default.has_value() == by_name.has_value() &&
                            (by_default ? *by_default == *by_name
                                        : by_default.error() == by_uncompressed.error()) &&
                            compressed_agrees,
                        "the default form decodes otherwise than the named one");
}

}  // namespace webcpp::crypto::test

#endif  // WEBCPP_CRYPTO_TEST_FUZZ_TARGET_HPP
