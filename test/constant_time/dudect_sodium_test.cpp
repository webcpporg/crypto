// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// dudect's statistics (spec section 8.3) on libsodium: X25519's agreement's time against its
// secret key, and Ed25519's signing's against its seed, each pair of classes differing only in
// the secret (all zero, against random ones); natively and under wasmtime, where the engine's
// compiler decides whether libsodium's field arithmetic stays constant time. On wasip2 the
// agreement's |t| is printed and not judged, an open finding whose cause is the host's DIT,
// which wasmtime does not set (see the end of main). The agreement is measured once more as the
// program's A/A control (x25519_agree_aa), both classes the all-zero secret key, prepared by the
// same instructions. Poly1305's authenticate is timed against its one-time key (case
// poly1305_authenticate: the all-zero key against random ones, 64 bytes of message fixed), and its
// verify against the tag (case poly1305_verify: the right tag with its last byte flipped against
// the right tag with its first byte flipped, the probe of a comparison that exits early; the key
// and the message fixed). Both of verify's classes fail: a success and a failure return by
// different paths, a difference of about 0.4 ns that dudect finds (|t| 13.7 to 32.7 natively on an
// Apple M5 Max, 2026-12-05, the matching tag against either wrong one) and that is public by
// design, the verdict being reported; the two failures read |t| 0.87. `--case <name>` measures
// one case alone. The planted build (dudect_planted_test.cpp) has the agreement alone, and no
// control.

#include "dudect.hpp"

#include <webcpp/crypto/authenticators/poly1305.hpp>
#include <webcpp/crypto/backends/sodium.hpp>
#include <webcpp/crypto/curves/ed25519.hpp>
#include <webcpp/crypto/curves/x25519.hpp>
#include <webcpp/crypto/signing.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <optional>
#include <span>
#include <vector>

namespace {

namespace test = webcpp::test;
namespace crypto = webcpp::crypto;
namespace x25519 = crypto::curves::x25519;
using crypto::backends::sodium;
using x25519_keypair = x25519::basic_keypair<sodium>;

// An agreement and a signature take 15 to 50 microseconds, natively and under wasmtime (Apple
// M5, 2026-11-18), hundreds of times an AES block: half of the 2,000,000 measurements of
// dudect_test.cpp. Under wasmtime the three cases took 4 minutes of CPU and 21 minutes of wall
// time on a heavily loaded Apple M5 Max (2026-11-21), past run.sh's default bound of 600
// seconds: the CI gives crypto's constant-time lane WEBCPP_WASIP2_TEST_TIMEOUT=1800, and a local
// wasip2 run of the lane may need the same variable.
constexpr std::size_t count = 1'000'000;

// Poly1305 of 64 bytes takes some tens of nanoseconds, as an AES block does: dudect_test.cpp's
// 2,000,000 measurements.
constexpr std::size_t poly1305_count = 2'000'000;

/**
 * Times X25519's agreement against its secret key: all zero, against random ones, or, with
 * `Control`, all zero for both classes; twice when judged, once when not (`measure_case`). The key
 * pair is made from the secret key unmeasured, so that the agreement alone is timed.
 * @param judged_case Whether its |t| counts in the verdict.
 * @param secret_key Where each measurement's secret key is written.
 * @param pair Where each measurement's key pair is made.
 * @param peer The peer's public key.
 * @return The statistic.
 */
template <bool Control>
test::t_statistic measure_agree(bool judged_case, std::array<std::uint8_t, 32>& secret_key,
                                std::optional<x25519_keypair>& pair,
                                x25519::public_key const& peer) {
    std::array<std::uint8_t, 32> const zero{};
    return test::measure_case(
        judged_case, count,
        [&](int which, auto& generator) {
            test::choose<Control>(which, generator, zero, secret_key);
            pair.emplace(*x25519_keypair::from_secret(secret_key));
        },
        [&] {
#ifdef WEBCPP_TEST_CRYPTO_PLANTED_LEAK
            // The planted leak: sixteen early-exit scans of the secret key, 512 reads for the
            // all-zero key and about sixteen for a random one, a few hundred nanoseconds. Four
            // scans, some tens of nanoseconds, sat at the threshold where the clock is coarse:
            // |t| 9.88 on GitHub's AMD EPYC 9V45 (clock resolution 20 ns, 2026-12-05). They run
            // inside the library's own guard, as a public operation's code would, so that DIT is
            // set over them where the CPU has it and the lane shows it does not hide a leak of
            // that size; the agreement's own guard then finds DIT set and leaves it so.
            webcpp::secure::timing_guard const timing;
            for (int scan = 0; scan < 16; ++scan) {
                for (auto const& byte : secret_key) {
                    if (*static_cast<std::uint8_t const volatile*>(&byte) != 0) {
                        break;
                    }
                }
            }
#endif
            static_cast<void>(pair->agree(peer));
        });
}

}  // namespace

// NOLINTNEXTLINE(misc-const-correctness): main's arguments have the type the standard gives them
int main(int argc, char** argv) {
#ifdef WEBCPP_TEST_CRYPTO_PLANTED_LEAK
    auto const selection = test::select_case(argc, argv, {"x25519_agree"});
#else
    auto const selection = test::select_case(argc, argv,
                                             {
                                                 "x25519_agree",
                                                 "ed25519_sign",
                                                 "poly1305_authenticate",
                                                 "poly1305_verify",
                                                 "x25519_agree_aa",
                                             });
#endif
    if (!selection) {
        return 2;
    }
    if (!test::report_data_independent_timing()) {
        return 1;
    }
    test::report_machine();
    std::array<std::uint8_t, 32> secret_key{};
    std::array<std::uint8_t, 32> peer_secret{};
    peer_secret.fill(0x24);
    auto const peer = *x25519_keypair::from_secret(peer_secret)->public_key();
    std::optional<x25519_keypair> pair;

#ifdef WEBCPP_TEST_CRYPTO_PLANTED_LEAK
    // The planted build measures only the agreement: it passes only when dudect finds the planted
    // leak there.
    auto const agree_t = measure_agree<false>(true, secret_key, pair, peer);
    test::report_case(
        "x25519_agree", agree_t, true,
        {{"secret_key", secret_key.data()}, {"peer", peer.bytes().data()}, {"object", &*pair}});
    std::printf("|t| X25519 agreement %.2f (threshold 10)\n", test::printed(agree_t.t));
    bool const found = test::printed(agree_t.t) >= 10;
    std::printf("planted leak %s\n", found ? "found" : "not found");
    return found ? 0 : 1;
#else
#ifdef __wasip2__
    // X25519's agreement under wasmtime is an open finding, measured and printed but left out of
    // the verdict on wasip2, the one WebAssembly target the lane runs: its |t| and the
    // investigation are in doc/tables/crypto.json (the X25519 family's constant_time on wasip2),
    // which the documentation's constant-time section renders. Its cause is measured: Apple
    // silicon's DIT, which wasmtime does not set and which the WebAssembly cannot set (with DIT
    // set in wasmtime's main thread, an experiment, |t| 1.5 to 2.1). Another WASI target is judged,
    // so that a run of the lane there shows its own value as a failure rather than skip it. Its
    // A/A control, both classes the same key, is judged here as everywhere. Unjudged, the
    // agreement is measured once (measure_case): a second run would change no verdict.
    bool const agree_judged = false;
    char const* const agree_note = " (wasip2: printed, not judged; an open finding)";
#else
    bool const agree_judged = true;
    char const* const agree_note = "";
#endif
    test::case_results results;
    if (selection->runs("x25519_agree")) {
        results.record(
            "x25519_agree", "X25519 agreement",
            measure_agree<false>(agree_judged, secret_key, pair, peer), agree_judged,
            {{"secret_key", secret_key.data()}, {"peer", peer.bytes().data()}, {"object", &*pair}},
            agree_note);
    }

    if (selection->runs("ed25519_sign")) {
        using keypair = crypto::curves::ed25519::basic_keypair<sodium>;
        std::array<std::uint8_t, 32> const zero{};
        std::array<std::uint8_t, 64> const message{};
        std::optional<keypair> signer;
        auto const sign_t = test::twice(
            count,
            [&](int which, auto& generator) {
                test::choose(which, generator, zero, secret_key);
                signer.emplace(*keypair::from_secret(secret_key));
            },
            [&] { static_cast<void>(signer->sign(crypto::signing_schemes::eddsa, message)); });
        results.record(
            "ed25519_sign", "Ed25519 signing", sign_t, true,
            {{"secret_key", secret_key.data()}, {"message", message.data()}, {"object", &*signer}});
    }

    if (selection->runs("poly1305_authenticate") || selection->runs("poly1305_verify")) {
        using poly1305 = crypto::authenticators::poly1305<sodium>;
        std::array<std::uint8_t, poly1305::key_size> const zero_key{};
        std::array<std::uint8_t, poly1305::key_size> key{};
        std::array<std::uint8_t, 64> message{};
        message.fill(0x17);
        if (selection->runs("poly1305_authenticate")) {
            using key_type = std::array<std::uint8_t, poly1305::key_size>;
            // One allocation holds every key and survives both seeds and the address report.
            std::vector<key_type> keys(poly1305_count);
            auto const authenticate_t = test::twice_prepared(
                std::span(keys),
                [&](int which, auto& generator, key_type& input) {
                    test::choose(which, generator, zero_key, input);
                },
                [&](key_type& input) {
                    static_cast<void>(poly1305::authenticate(input, message));
                });
            results.record("poly1305_authenticate", "Poly1305 authenticate", authenticate_t, true,
                           {{"key", keys.front().data()}, {"message", message.data()}});
        }
        if (selection->runs("poly1305_verify")) {
            key.fill(0x42);
            auto const right = *poly1305::authenticate(key, message);
            std::array<std::uint8_t, poly1305::tag_size> nearly_right{};
            std::copy(right.data(), right.data() + right.size(), nearly_right.begin());
            auto wrong_at_start = nearly_right;
            nearly_right[poly1305::tag_size - 1] ^= 1U;
            wrong_at_start[0] ^= 1U;
            std::array<std::uint8_t, poly1305::tag_size> tag{};
            auto const verify_t = test::twice(
                poly1305_count,
                [&](int which, auto& generator) {
                    test::choose_between(which, generator, nearly_right, wrong_at_start, tag);
                },
                [&] { static_cast<void>(poly1305::verify(key, message, tag)); });
            results.record("poly1305_verify", "Poly1305 verify", verify_t, true,
                           {{"tag", tag.data()}, {"key", key.data()}, {"message", message.data()}});
        }
    }

    if (selection->runs("x25519_agree_aa")) {
        results.record(
            "x25519_agree_aa", "X25519 agreement A/A",
            measure_agree<true>(true, secret_key, pair, peer), true,
            {{"secret_key", secret_key.data()}, {"peer", peer.bytes().data()}, {"object", &*pair}});
    }

    results.print();
    return test::verdict(results.passes());
#endif
}
