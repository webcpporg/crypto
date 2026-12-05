// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// dudect's statistics (spec section 8.3): BearSSL's AES-GCM and ChaCha20-Poly1305 seal's time
// against its key, open's against its tag (the failure's zeroing included), ctaes's block
// encryption's against its key, ChaCha20's apply_keystream against its key (case
// chacha20_keystream: the all-zero key against random ones, the nonce, the counter and 64 bytes of
// data fixed), constant_time_equal's against its second argument, and P-256's
// ECDSA signing and ECDH's x against the key pair's scalar (one fixed scalar, against random ones;
// the digest and the peer's public key fixed), each key pair made before its measurement,
// unmeasured; natively and under wasmtime, where the engine's compiler decides whether BearSSL's
// 64-bit multiplication stays constant time. ChaCha20-Poly1305's open is measured once more as the
// program's A/A control (chacha_open_aa), both classes the same nearly right tag, prepared by
// the same instructions. hash's Base58Check's secret decode of a WIF key (case base58_decode,
// hash's design D4) is measured against its text: two fixed texts of one length, two compressed
// WIF keys of Bitcoin Core's key_io_valid.json, decoded into a codecs::secret_bytes, codecs'
// constant-time conversion, with its A/A control (base58_decode_aa). HPKE's key schedule (case
// hpke_key_schedule, design B6), the composition HPKE adds to its curves and AEADs, which their
// own cases measure: RFC 9180's KeySchedule of a P-256, HKDF-SHA256 and AES-128-GCM suite on
// BearSSL in auth_psk mode, its labeled HKDF over pieces (webcpp::hash's) and the AEAD keyed from
// it, against the shared secret (all zero, against random ones), the pre-shared key and the info
// fixed; with its A/A control (hpke_key_schedule_aa), both classes the all-zero secret. On a WASI
// target every case is printed and none is judged (`unjudged_here`). `--case <name>` measures one
// case alone.

#include "dudect.hpp"

#include <webcpp/crypto/backends/bearssl.hpp>
#include <webcpp/crypto/backends/ctaes.hpp>
#include <webcpp/crypto/ciphers/aes.hpp>
#include <webcpp/crypto/ciphers/chacha20.hpp>
#include <webcpp/crypto/ciphers/chacha20_poly1305.hpp>
#include <webcpp/crypto/ciphers/gcm.hpp>
#include <webcpp/crypto/curves/p256.hpp>
#include <webcpp/crypto/public_key_encryption/hpke.hpp>
#include <webcpp/crypto/signing.hpp>
#include <webcpp/hash/base58_with_checksum.hpp>
#include <webcpp/secure/constant_time_equal.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <optional>
#include <string_view>
#include <utility>

namespace {

namespace test = webcpp::test;

constexpr std::size_t count = 2'000'000;

/**
 * Why this program judges none of its cases on a WASI target (`\__wasi__`: wasip2, wasip3 and any
 * other), nullptr elsewhere. The owner's decision of 2026-12-04: under wasmtime the timing of
 * these cases follows the processor of the runner they run on, not the code measured, so a
 * verdict there would pass or fail with the machine drawn. On GitHub's hosted AMD EPYC 9V74,
 * wasip2 runs read |t| 30 to 150 on constant_time_equal and 11 to 12 on gcm_seal and
 * ctaes_encrypt, failing pull requests and main that changed none of them. Probed on 24 hosted
 * runners (2026-12-05, wasmtime 50.0.1, all-zero key against a fixed 0x42 key, 3 rounds each):
 * the leak is in bitsliced AES as wasmtime compiles it for AMD Zen 3 and Zen 4 alone. BearSSL's
 * ct64 CTR (this backend's choice on wasm) read up to 6.3 on the 9V74 and its ct CTR up to 8.7,
 * against A/A controls below 2.7; gcm_seal read up to 74 and ctaes_encrypt up to 12 on the 7763.
 * The same code natively on the same processors, every GHASH (ctmul64, ctmul32, ctmul), a plain
 * store and load by value, the Zen 5 9V45 and the Intel 8370C, 8573C and 6975P-C all read below
 * 4.1; BearSSL's table AES, the probe's positive control, read 43 to 816. No constant-time AES of
 * BearSSL is clean there, so no backend choice removes it; the harness is not its cause. Every
 * case is still measured and printed there, once (`measure_case`), so that its value stays in the
 * log; the program then passes, and the CI's judge, which measures again only a case printed
 * `judged=yes`, measures none of them again.
 * Natively every case is judged, as are memcheck's and MemorySanitizer's runs of the same code,
 * and dudect_sodium and dudect_secp256k1 keep their own verdicts under wasmtime.
 */
#ifdef __wasi__
constexpr char const* unjudged_here =
    "WASI, where wasmtime's timing follows the runner's processor (the owner's decision, "
    "2026-12-04)";
#else
constexpr char const* unjudged_here = nullptr;
#endif

/**
 * Times an AEAD's seal, whose two classes differ only in the key (all zero, against random keys),
 * and its open, whose two classes both fail (the right tag with its last byte flipped, against
 * random wrong tags), the classic probe of an early exit; a success and a failure differ by
 * design (the failure zeroes data and returns another way), and that difference is public. With
 * `control`, the open is measured once more with both classes the nearly right tag, the A/A
 * control.
 * @param results Where each case measured is recorded.
 * @param selection The cases to measure.
 * @param seal_name The seal's case.
 * @param seal_label Its name in the human line.
 * @param open_name The open's case.
 * @param open_label Its name in the human line.
 * @param control The A/A control's case, or nullptr for none.
 * @param control_label Its name in the human line.
 */
template <class Aead>
void measure_aead(test::case_results& results, test::case_selection const& selection,
                  char const* seal_name, char const* seal_label, char const* open_name,
                  char const* open_label, char const* control, char const* control_label) {
    std::array<std::uint8_t, 32> const zero_key{};
    std::array<std::uint8_t, 32> key{};
    std::array<std::uint8_t, Aead::nonce_size> const nonce{};
    std::array<std::uint8_t, 64> data{};
    std::optional<Aead> made;

    if (selection.runs(seal_name)) {
        auto const seal = test::measure_case(
            results.judges(true), count,
            [&](int which, auto& generator) {
                test::choose(which, generator, zero_key, key);
                made.emplace(*Aead::from_key(key));
            },
            [&] { static_cast<void>(made->seal(nonce, {}, data)); });
        results.record(seal_name, seal_label, seal, true,
                       {{"data", data.data()}, {"key", key.data()}, {"object", &*made}});
    }

    bool const open = selection.runs(open_name);
    bool const open_control = control != nullptr && selection.runs(control);
    if (!open && !open_control) {
        return;
    }
    key.fill(0x42);
    made.emplace(*Aead::from_key(key));
    std::array<std::uint8_t, 64> const plaintext{};
    std::array<std::uint8_t, 64> ciphertext = plaintext;
    auto const right = *made->seal(nonce, {}, ciphertext);
    std::array<std::uint8_t, 16> nearly_right{};
    std::copy(right.data(), right.data() + right.size(), nearly_right.begin());
    nearly_right[15] ^= 1U;
    std::array<std::uint8_t, 16> tag{};
    auto const measure_open = [&]<bool Control> {
        return test::measure_case(
            results.judges(true), count,
            [&](int which, auto& generator) {
                data = ciphertext;
                test::choose<Control>(which, generator, nearly_right, tag);
                if (std::equal(tag.begin(), tag.end(), right.data())) {
                    tag[15] ^= 1U;  // a random tag equal to the right one, which never happens
                }
            },
            [&] { static_cast<void>(made->open(nonce, {}, data, tag)); });
    };
    if (open) {
        results.record(open_name, open_label, measure_open.template operator()<false>(), true,
                       {{"data", data.data()}, {"tag", tag.data()}, {"object", &*made}});
    }
    if (open_control) {
        results.record(control, control_label, measure_open.template operator()<true>(), true,
                       {{"data", data.data()}, {"tag", tag.data()}, {"object", &*made}});
    }
}

/**
 * Times P-256's ECDSA signing of a fixed digest (case p256_sign) and its ECDH's x, `agree`, with a
 * fixed peer (case p256_ecdh_x), the two classes differing only in the key pair's scalar: a fixed
 * one, against random ones, each key pair made before its measurement, unmeasured.
 * @param results Where each case measured is recorded.
 * @param selection The cases to measure.
 * @return false when the peer's key pair was refused, which fails the program.
 */
bool measure_p256(test::case_results& results, test::case_selection const& selection) {
    bool const sign = selection.runs("p256_sign");
    bool const ecdh_x = selection.runs("p256_ecdh_x");
    if (!sign && !ecdh_x) {
        return true;
    }
    using keypair = webcpp::crypto::curves::p256::basic_keypair<webcpp::crypto::backends::bearssl>;
    // Signing takes about 190 microseconds and the ECDH 145 natively (a release build on an Apple
    // M5 Max under load, 2026-11-21); with 100,000 measurements of each, the whole program ran in
    // about three minutes natively and two under wasmtime, well within wasmtime's 600 seconds.
    constexpr std::size_t p256_count = 100'000;
    std::array<std::uint8_t, 32> fixed{};
    fixed.fill(0x42);
    std::array<std::uint8_t, 32> scalar{};
    std::array<std::uint8_t, 32> digest{};
    digest.fill(0x17);
    std::array<std::uint8_t, 32> peer_scalar{};
    peer_scalar.fill(0x24);
    auto const peer = keypair::from_secret(peer_scalar);
    auto const peer_key = peer ? peer->public_key() : peer.error();
    if (!peer_key) {
        std::printf("the peer's key pair was refused\n");
        return false;
    }
    std::optional<keypair> pair;
    auto const prepare = [&](int which, auto& generator) {
        test::choose(which, generator, fixed, scalar);
        // A random scalar is 0 or not below n only with probability about 2^-32.
        auto made = keypair::from_secret(scalar);
        if (!made) {
            made = keypair::from_secret(fixed);
        }
        pair.emplace(std::move(*made));
    };
    if (sign) {
        auto const sign_t = test::measure_case(results.judges(true), p256_count, prepare, [&] {
            static_cast<void>(pair->sign(webcpp::crypto::signing_schemes::ecdsa_sha256,
                                         webcpp::crypto::signing_schemes::prehashed{digest}));
        });
        results.record("p256_sign", "p256 sign", sign_t, true,
                       {{"digest", digest.data()}, {"scalar", scalar.data()}, {"object", &*pair}});
    }
    if (ecdh_x) {
        auto const ecdh_t = test::measure_case(results.judges(true), p256_count, prepare,
                                               [&] { static_cast<void>(pair->agree(*peer_key)); });
        results.record("p256_ecdh_x", "p256 agree", ecdh_t, true,
                       {{"peer", &*peer_key}, {"scalar", scalar.data()}, {"object", &*pair}});
    }
    return true;
}

/**
 * Times HPKE's key schedule against its shared secret (case hpke_key_schedule): all zero, against
 * random ones, the info, the pre-shared key and its id fixed; and its A/A control
 * (hpke_key_schedule_aa), both classes the all-zero secret, prepared by the same instructions. The
 * schedule computes two labeled extracts of public inputs, the secret's extract under the shared
 * secret, three labeled expands under it, and keys the AEAD.
 * @param results Where each case measured is recorded.
 * @param selection The cases to measure.
 */
void measure_hpke(test::case_results& results, test::case_selection const& selection) {
    namespace hpke = webcpp::crypto::public_key_encryption::hpke;
    using suite =
        hpke::suite<hpke::key_encapsulation::p256_hkdf_sha256, hpke::key_derivation::hkdf_sha256,
                    hpke::cipher::aes128_gcm, webcpp::crypto::backends::bearssl>;
    // A schedule takes about 20 microseconds natively: a tenth of the AEADs' measurements.
    constexpr std::size_t hpke_count = count / 10;
    std::array<std::uint8_t, 32> const zero{};
    std::array<std::uint8_t, 32> shared_secret{};
    std::array<std::uint8_t, 32> psk_key{};
    psk_key.fill(0x55);
    std::array<std::uint8_t, 4> const psk_id{'p', 's', 'k', '1'};
    std::array<std::uint8_t, 4> const info{'i', 'n', 'f', 'o'};
    auto const schedule = [&] {
        auto values = webcpp::crypto::detail::hpke_key_schedule<suite>(0x03, shared_secret, info,
                                                                       psk_key, psk_id);
        auto const core = webcpp::crypto::detail::hpke_context_core<suite>::from_schedule(*values);
        static_cast<void>(core);
    };
    if (selection.runs("hpke_key_schedule")) {
        auto const schedule_t = test::twice(
            hpke_count,
            [&](int which, auto& generator) {
                test::choose(which, generator, zero, shared_secret);
            },
            schedule);
        results.record("hpke_key_schedule", "HPKE key schedule", schedule_t, true,
                       {{"shared_secret", shared_secret.data()}, {"psk", psk_key.data()}});
    }
    if (selection.runs("hpke_key_schedule_aa")) {
        auto const control_t = test::twice(
            hpke_count,
            [&](int which, auto& generator) {
                test::choose<true>(which, generator, zero, shared_secret);
            },
            schedule);
        results.record("hpke_key_schedule_aa", "HPKE key schedule A/A", control_t, true,
                       {{"shared_secret", shared_secret.data()}, {"psk", psk_key.data()}});
    }
}

/**
 * Times hash's Base58Check's secret decode of a WIF key's text into a codecs::secret_bytes (case
 * base58_decode), the two classes two fixed texts of one length, both valid: two compressed WIF
 * keys of Bitcoin Core's key_io_valid.json on the main chain, whose payloads are 34 bytes; and its
 * A/A control (base58_decode_aa), both classes the first text, prepared by the same instructions.
 * Both texts are decoded once before any measurement: unless each gives its 34 bytes, the cases
 * would measure the checksum's failure rather than the secret decode, and the program fails.
 * @param results Where each case measured is recorded.
 * @param selection The cases to measure.
 * @return false when a text does not decode to 34 bytes, which fails the program.
 */
bool measure_base58(test::case_results& results, test::case_selection const& selection) {
    bool const decode = selection.runs("base58_decode");
    bool const control = selection.runs("base58_decode_aa");
    if (!decode && !control) {
        return true;
    }
    namespace codecs = webcpp::codecs;
    // A decode takes under 5 microseconds natively and under wasmtime (a release build on an
    // Apple M5 Max under load, 2026-12-01): the program's 2,000,000 measurements take about ten
    // seconds natively and twenty under wasmtime.
    constexpr std::string_view first_key = "L5nJeqKmpHp4P7F8ZYyjwc5a7P4d8EabuGAzfGJk7yC1BJyzNaEd";
    constexpr std::string_view second_key = "KwuVvu6hsuEMHrfFWJQV64tRrWX3QzqHH18JuAHYqYV6dqBvNKxd";
    static_assert(first_key.size() == second_key.size());
    std::array<std::uint8_t, first_key.size()> first{};
    std::array<std::uint8_t, second_key.size()> second{};
    std::ranges::copy(first_key, first.begin());
    std::ranges::copy(second_key, second.begin());
    for (std::string_view const key : {first_key, second_key}) {
        auto const payload = codecs::decode<codecs::secret_bytes<100>>(
            webcpp::hash::formats::base58_with_checksum, key);
        if (!payload || payload->size() != 34) {
            std::printf("a WIF text of the base58 cases does not decode to 34 bytes\n");
            return false;
        }
    }
    std::array<std::uint8_t, first_key.size()> text{};
    auto const measure_decode = [&](std::array<std::uint8_t, first_key.size()> const& other) {
        return test::measure_case(
            results.judges(true), count,
            [&](int which, auto& generator) {
                test::choose_between(which, generator, first, other, text);
            },
            [&] {
                static_cast<void>(codecs::decode<codecs::secret_bytes<100>>(
                    webcpp::hash::formats::base58_with_checksum,
                    std::string_view{reinterpret_cast<char const*>(text.data()), text.size()}));
            });
    };
    // Under wasmtime on wasip2 the decode read |t| 15 to 18 on an Apple M5 Max (2026-12-01),
    // class 0 about 1.5 ns slower in 5 us, where its A/A control read below 3 and the decode below
    // 3 natively, where secure's guard sets DIT; the public decode of the same texts read 200 to
    // 340, the checksum alone (hash's double_sha256) below 2 and base58's secret decode with no
    // checksum 8 to 10. An open finding, whose cause is codecs' secret conversion without DIT,
    // which the WebAssembly cannot set, X25519's measured cause, not measured here; on a WASI
    // target no case of this program is judged (`unjudged_here`).
    if (decode) {
        results.record("base58_decode", "base58 decode", measure_decode(second), true,
                       {{"text", text.data()}});
    }
    if (control) {
        results.record("base58_decode_aa", "base58 decode A/A", measure_decode(first), true,
                       {{"text", text.data()}});
    }
    return true;
}

}  // namespace

// NOLINTNEXTLINE(misc-const-correctness): main's arguments have the type the standard gives them
int main(int argc, char** argv) {
    auto const selection = test::select_case(argc, argv,
                                             {
                                                 "gcm_seal",
                                                 "gcm_open",
                                                 "chacha_seal",
                                                 "chacha_open",
                                                 "ctaes_encrypt",
                                                 "chacha20_keystream",
                                                 "constant_time_equal",
                                                 "chacha_open_aa",
                                                 "p256_sign",
                                                 "p256_ecdh_x",
                                                 "base58_decode",
                                                 "base58_decode_aa",
                                                 "hpke_key_schedule",
                                                 "hpke_key_schedule_aa",
                                             });
    if (!selection) {
        return 2;
    }
    if (!test::report_data_independent_timing()) {
        return 1;
    }
    test::report_machine();
    namespace crypto = webcpp::crypto;
    namespace secure = webcpp::secure;
    using block_cipher = crypto::ciphers::aes256<crypto::backends::ctaes>;
    test::case_results results{unjudged_here};
    measure_aead<crypto::ciphers::gcm<crypto::ciphers::aes256<crypto::backends::bearssl>>>(
        results, *selection, "gcm_seal", "seal", "gcm_open", "open", nullptr, nullptr);
    measure_aead<crypto::ciphers::chacha20_poly1305<crypto::backends::bearssl>>(
        results, *selection, "chacha_seal", "chacha seal", "chacha_open", "chacha open",
        "chacha_open_aa", "chacha open A/A");

    if (selection->runs("ctaes_encrypt")) {
        std::array<std::uint8_t, 32> const zero_key{};
        std::array<std::uint8_t, 32> key{};
        std::optional<block_cipher> block_made;
        std::array<std::uint8_t, 16> block{};
        auto const block_t = test::measure_case(
            results.judges(true), count,
            [&](int which, auto& generator) {
                test::choose(which, generator, zero_key, key);
                block_made.emplace(*block_cipher::from_key(key));
                block.fill(0);
            },
            [&] { static_cast<void>(block_made->encrypt(block)); });
        results.record("ctaes_encrypt", "ctaes", block_t, true,
                       {{"block", block.data()}, {"key", key.data()}, {"object", &*block_made}});
    }

    if (selection->runs("chacha20_keystream")) {
        using stream_cipher = crypto::ciphers::chacha20<crypto::backends::bearssl>;
        std::array<std::uint8_t, 32> const zero_key{};
        std::array<std::uint8_t, 32> key{};
        std::array<std::uint8_t, stream_cipher::nonce_size> const nonce{};
        std::array<std::uint8_t, 64> data{};
        std::optional<stream_cipher> stream_made;
        auto const keystream_t = test::measure_case(
            results.judges(true), count,
            [&](int which, auto& generator) {
                test::choose(which, generator, zero_key, key);
                stream_made.emplace(*stream_cipher::from_key(key));
                data.fill(0);
            },
            [&] { static_cast<void>(stream_made->apply_keystream(nonce, data, 1)); });
        results.record("chacha20_keystream", "chacha20 keystream", keystream_t, true,
                       {{"data", data.data()}, {"key", key.data()}, {"object", &*stream_made}});
    }

    if (selection->runs("constant_time_equal")) {
        std::array<std::uint8_t, 16> const a{};
        std::array<std::uint8_t, 16> b{};
        bool volatile sink = false;  // keeps the comparison from being optimised away
        // The classes differ only in the second argument: equal to the first, against random.
        auto const compared_t = test::measure_case(
            results.judges(true), count,
            [&](int which, auto& generator) { test::choose(which, generator, a, b); },
            [&] { sink = secure::constant_time_equal(a, b); });
        results.record("constant_time_equal", "constant_time_equal", compared_t, true,
                       {{"a", a.data()}, {"b", b.data()}});
    }

    if (!measure_p256(results, *selection)) {
        return 1;
    }

    if (!measure_base58(results, *selection)) {
        return 1;
    }

    measure_hpke(results, *selection);

    results.print();
    return test::verdict(results.passes());
}
