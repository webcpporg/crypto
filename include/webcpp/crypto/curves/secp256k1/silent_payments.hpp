// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

/**
 secp256k1's silent payments on libsecp256k1 (BIP 352): the sender's outputs to a reusable
 address of two keys, scan and spend, the recipient's labels, and the recipient's scan of a
 transaction's outputs, which finds its payments and the tweaks that spend them.
 Addresses, transactions and the choice of eligible inputs are a domain library's.

 @see "Silent payments", in the guide's secp256k1 chapter.
*/
#ifndef WEBCPP_CRYPTO_CURVES_SECP256K1_SILENT_PAYMENTS_HPP
#define WEBCPP_CRYPTO_CURVES_SECP256K1_SILENT_PAYMENTS_HPP

#include <webcpp/crypto/config.hpp>

#include <webcpp/crypto/backends/secp256k1.hpp>
#include <webcpp/crypto/curves/secp256k1.hpp>
#include <webcpp/crypto/detail/capabilities.hpp>
#include <webcpp/crypto/detail/defaults.hpp>
#include <webcpp/crypto/error.hpp>
#include <webcpp/secure/secret.hpp>
#include <webcpp/secure/timing_guard.hpp>

#include <boost/system/result.hpp>

#include <algorithm>
#include <array>
#include <concepts>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <type_traits>

namespace webcpp::crypto::detail {

/**
 * The refusal of a backend other than libsecp256k1 by the family
 * `families::secp256k1_silent_payments`: the functions of `curves/secp256k1/silent_payments.hpp`.
 *
 * @tparam Backend The backend named.
 */
template <class Backend>
struct secp256k1_refusal<families::secp256k1_silent_payments, Backend, false> {
    WEBCPP_CRYPTO_DETAIL_REFUSE_SECP256K1_SILENT_PAYMENTS(Backend);
};

/** The engine of silent payments (design D8). */
using secp256k1_silent_payments_engine =
    secp256k1_engine_of<backend::secp256k1_capabilities::silent_payments>;

/**
 * Calls a lookup of type `LabelLookup` with a candidate label.
 *
 * @tparam LabelLookup The lookup's type, which satisfies `label_lookup`.
 * @param lookup_object The lookup.
 * @param label_bytes The candidate label's 33 bytes.
 * @return Its tweak's 32 bytes, which stay valid until the next call; null when it is no label.
 */
template <class LabelLookup>
[[nodiscard]] unsigned char const* secp256k1_call_label_lookup(
    void const* lookup_object, unsigned char const* label_bytes) noexcept {
    // Exactly the concept's type: its span points into storage the lookup owns.
    std::optional<std::span<std::uint8_t const, 32>> const found_tweak =
        (*static_cast<LabelLookup const*>(lookup_object))(
            std::span<std::uint8_t const, 33>(label_bytes, 33));
    return found_tweak ? found_tweak->data() : nullptr;
}

}  // namespace webcpp::crypto::detail

namespace webcpp::crypto::curves::secp256k1::silent_payments {

/** The size of a transaction's smallest outpoint, serialised: 36 bytes. */
inline constexpr std::size_t outpoint_size = 36;

/** The most outputs one scan key's group may hold (BIP 352's limit). */
inline constexpr std::size_t group_limit =
    webcpp::crypto::detail::secp256k1_silent_payments_engine::group_limit;

/**
 * A recipient as the sender reads it from the address: its scan and spend keys (decoding
 * the address is a domain library's).
 */
struct recipient {
    /** The scan key, whose secret the recipient scans with. */
    public_key scan_key;
    /** The spend key, labelled or not, which each output tweaks. */
    public_key spend_key;
};

/** A label (`secp256k1_silentpayments_label`, serialised) and its tweak. */
struct label {
    /** The label's point, SEC1 compressed: the tweak times the generator. */
    std::array<std::uint8_t, 33> point;
    /** The label's tweak, which the scan adds to an output found with this label. */
    std::array<std::uint8_t, 32> tweak;
};

/**
 * An output the recipient found: its x-only key, the tweak that spends it (added to the
 * spend secret key with `secret_key_tweak_add`), and the label it was sent to, if any.
 */
struct found_output {
    /** The output's x-only key. */
    std::array<std::uint8_t, 32> output_key{};
    /** The spend secret key plus this tweak is the output's secret key. */
    secure::secret<32> spend_tweak;
    /** The label the output was sent to, or none for the address without a label. */
    std::optional<std::array<std::uint8_t, 33>> label_point;
};

/**
 * The previous outputs' summary a recipient scans with: the sum of the eligible inputs' public
 * keys and the input hash (libsecp256k1's `secp256k1_silentpayments_prevouts_summary`, 101
 * bytes), public, copied freely, made only by `make_previous_outputs_summary`.
 */
class previous_outputs_summary {
private:
    friend struct webcpp::crypto::detail::secp256k1_access;

    previous_outputs_summary() noexcept = default;

    webcpp::crypto::detail::secp256k1_silent_payments_engine::summary native_value_{};
};

/**
 * Whether `LabelLookup` can look up a label for `scan_outputs`.
 *
 * Called with a candidate label's 33 bytes, it returns exactly
 * `std::optional<std::span<std::uint8_t const, 32>>`: a span over the label's 32-byte tweak, or
 * `std::nullopt`. The lookup owns the bytes the span points into for the call: they stay valid
 * until the lookup is called again, since libsecp256k1 reads them after the lookup returns. A
 * result returned by value, such as a `std::array` or a `std::optional` of one, would be gone by
 * then, so no other result type is accepted, a convertible one included. The lookup is noexcept,
 * since libsecp256k1's C frames are between the scan and the lookup.
 *
 * @tparam LabelLookup The lookup's type.
 */
template <class LabelLookup>
concept label_lookup =
    std::is_nothrow_invocable_v<LabelLookup const&, std::span<std::uint8_t const, 33>> &&
    std::same_as<std::invoke_result_t<LabelLookup const&, std::span<std::uint8_t const, 33>>,
                 std::optional<std::span<std::uint8_t const, 32>>>;

/** The lookup of a recipient with no labels: it knows none. */
struct no_labels {
    /**
     * Finds no label.
     *
     * @return `std::nullopt`.
     */
    [[nodiscard]] std::optional<std::span<std::uint8_t const, 32>> operator()(
        std::span<std::uint8_t const, 33> /*candidate_label*/) const noexcept {
        return std::nullopt;
    }
};

/**
 * The workspace `create_outputs` needs, in bytes.
 *
 * @param recipient_count The number of recipients.
 * @param taproot_input_count The number of Taproot inputs.
 * @param plain_input_count The number of other eligible inputs.
 * @return The recipients' structs and their pointers, the outputs and their pointers, the
 * Taproot key pairs' pointers, the plain inputs' secrets and their pointers, and one
 * `alignof(std::max_align_t)` of padding per array.
 */
[[nodiscard]] constexpr std::size_t send_workspace_size(std::size_t recipient_count,
                                                        std::size_t taproot_input_count,
                                                        std::size_t plain_input_count) noexcept {
    using engine = webcpp::crypto::detail::secp256k1_silent_payments_engine;
    return (recipient_count * (sizeof(engine::recipient) + sizeof(void*) +
                               sizeof(engine::xonly_point) + sizeof(void*))) +
           (taproot_input_count * sizeof(void*)) + (plain_input_count * (32 + sizeof(void*))) +
           (7 * alignof(std::max_align_t));
}

/**
 * The workspace `make_previous_outputs_summary` needs, in bytes.
 *
 * @param taproot_input_count The number of Taproot inputs' x-only keys.
 * @param plain_input_count The number of other eligible inputs' keys.
 * @return The parsed x-only keys and their pointers, the plain keys' pointers, and one
 * `alignof(std::max_align_t)` of padding per array.
 */
[[nodiscard]] constexpr std::size_t summary_workspace_size(std::size_t taproot_input_count,
                                                           std::size_t plain_input_count) noexcept {
    using engine = webcpp::crypto::detail::secp256k1_silent_payments_engine;
    return (taproot_input_count * (sizeof(engine::xonly_point) + sizeof(void*))) +
           (plain_input_count * sizeof(void*)) + (3 * alignof(std::max_align_t));
}

/**
 * The workspace `scan_outputs` needs, in bytes.
 *
 * @param output_count The number of the transaction's outputs.
 * @return The parsed outputs and their pointers, libsecp256k1's found outputs and their
 * pointers, and one `alignof(std::max_align_t)` of padding per array.
 */
[[nodiscard]] constexpr std::size_t scan_workspace_size(std::size_t output_count) noexcept {
    using engine = webcpp::crypto::detail::secp256k1_silent_payments_engine;
    return (output_count * (sizeof(engine::xonly_point) + sizeof(void*) +
                            sizeof(engine::found_output) + sizeof(void*))) +
           (4 * alignof(std::max_align_t));
}

}  // namespace webcpp::crypto::curves::secp256k1::silent_payments

namespace webcpp::crypto::curves::secp256k1::silent_payments {

/**
 * The sender's outputs (`secp256k1_silentpayments_sender_create_outputs`): one x-only key
 * per recipient, in the recipients' order, from the secret keys of the transaction's eligible
 * inputs, Taproot inputs (their keys negated for an odd y, as BIP 352 says) apart from the
 * others, and the smallest outpoint, which the caller determines.
 *
 * The context is the first Taproot input's key pair's, else the first plain input's.
 *
 * Tip: every output made must be in the transaction, and the outpoint must be the transaction's
 * smallest, or the recipient never finds the payment.
 *
 * @tparam Backend The key pairs' backend, `backends::secp256k1`.
 * @param recipient_list The recipients, at least one; a recipient paid twice is listed twice.
 * @param smallest_outpoint The smallest outpoint of all the transaction's inputs, serialised.
 * @param taproot_inputs The key pairs of the Taproot inputs.
 * @param plain_inputs The key pairs of the other eligible inputs.
 * @param output_keys One per recipient, where the outputs' x-only keys go.
 * @param pointer_space At least
 * `send_workspace_size(recipient_list.size(), taproot_inputs.size(), plain_inputs.size())` bytes;
 * zero when the function returns, whatever it returns.
 * @return Nothing; `invalid_input_size` (no recipient, no input at all, outputs not one per
 * recipient, a short workspace, more than `group_limit` recipients sharing a scan key, which
 * webcpp counts only when there are more recipients than that); `invalid_state` (a moved-from
 * key pair, or a null pointer among the inputs); `invalid_secret_key` when libsecp256k1
 * refuses: the inputs' keys sum to zero, or a recipient's spend key gives no output, which only
 * a key chosen against the sender can.
 */
template <class Backend = default_backend_t<families::secp256k1_silent_payments>>
[[nodiscard]] boost::system::result<void> create_outputs(
    std::span<recipient const> recipient_list,
    std::span<std::uint8_t const, outpoint_size> smallest_outpoint,
    std::span<std::type_identity_t<basic_keypair<Backend>> const* const> taproot_inputs,
    std::span<std::type_identity_t<basic_keypair<Backend>> const* const> plain_inputs,
    std::span<std::array<std::uint8_t, 32>> output_keys, workspace pointer_space) noexcept {
    secure::timing_guard const timing_scope;
    static_assert(
        webcpp::crypto::detail::secp256k1_refuses_others<families::secp256k1_silent_payments,
                                                         Backend>);
    // The carver first: it wipes the workspace, the plain inputs' secrets in it, on every return.
    webcpp::crypto::detail::secp256k1_workspace pointer_carver(pointer_space);
    std::size_t const recipient_count = recipient_list.size();
    std::size_t const taproot_count = taproot_inputs.size();
    std::size_t const plain_count = plain_inputs.size();
    // libsecp256k1 checks the counts with ARG_CHECK, whose callback aborts: refused first here.
    if (recipient_count == 0 || (taproot_count == 0 && plain_count == 0) ||
        output_keys.size() != recipient_count ||
        pointer_space.size() < send_workspace_size(recipient_count, taproot_count, plain_count)) {
        return error::invalid_input_size;
    }
    using access = webcpp::crypto::detail::secp256k1_access;
    // Every pointer is checked before any is used, as libsecp256k1's ARG_CHECKs would.
    auto const usable_input = [](basic_keypair<Backend> const* signing_input) {
        return signing_input != nullptr && access::keyed(*signing_input);
    };
    if (!std::ranges::all_of(taproot_inputs, usable_input) ||
        !std::ranges::all_of(plain_inputs, usable_input)) {
        return error::invalid_state;
    }
    using engine = webcpp::crypto::detail::secp256k1_silent_payments_engine;
    auto* const recipient_values = pointer_carver.take<engine::recipient>(recipient_count);
    auto* const recipient_pointers = pointer_carver.take<engine::recipient const*>(recipient_count);
    auto* const output_values = pointer_carver.take<engine::xonly_point>(recipient_count);
    auto* const output_pointers = pointer_carver.take<engine::xonly_point*>(recipient_count);
    // Arrays of no elements are nullptr, as libsecp256k1 requires of a side with no input.
    auto* const taproot_pointers = pointer_carver.take<engine::key_handle>(taproot_count);
    auto* const plain_secrets = pointer_carver.take<std::array<unsigned char, 32>>(plain_count);
    auto* const plain_pointers = pointer_carver.take<unsigned char const*>(plain_count);
    if (recipient_values == nullptr || recipient_pointers == nullptr || output_values == nullptr ||
        output_pointers == nullptr || (taproot_count != 0 && taproot_pointers == nullptr) ||
        (plain_count != 0 && (plain_secrets == nullptr || plain_pointers == nullptr))) {
        return error::invalid_input_size;
    }
    for (std::size_t item_index = 0; item_index < recipient_count; ++item_index) {
        engine::make_recipient(access::point(recipient_list[item_index].scan_key),
                               access::point(recipient_list[item_index].spend_key), item_index,
                               recipient_values[item_index]);
        recipient_pointers[item_index] = &recipient_values[item_index];
        output_values[item_index] = engine::xonly_point{};
        output_pointers[item_index] = &output_values[item_index];
    }
    for (std::size_t item_index = 0; item_index < taproot_count; ++item_index) {
        taproot_pointers[item_index] =
            engine::key_handle_of(access::key_state(*taproot_inputs[item_index]));
    }
    for (std::size_t item_index = 0; item_index < plain_count; ++item_index) {
        if (auto const exported = webcpp::crypto::detail::secp256k1_key_engine::export_secret(
                access::key_state(*plain_inputs[item_index]), plain_secrets[item_index]);
            !exported) {
            return exported.error();
        }
        plain_pointers[item_index] = plain_secrets[item_index].data();
    }
    auto const* const first_signer = taproot_count != 0 ? taproot_inputs[0] : plain_inputs[0];
    std::span<engine::recipient const*> const recipient_span(recipient_pointers, recipient_count);
    if (!engine::create_outputs(access::key_state(*first_signer),
                                std::span(output_pointers, recipient_count), recipient_span,
                                smallest_outpoint, std::span(taproot_pointers, taproot_count),
                                std::span(plain_pointers, plain_count))) {
        if (recipient_count > group_limit && engine::over_group_limit(recipient_span)) {
            return error::invalid_input_size;
        }
        return error::invalid_secret_key;
    }
    for (std::size_t item_index = 0; item_index < recipient_count; ++item_index) {
        webcpp::crypto::detail::secp256k1_point_engine::serialize_xonly(output_values[item_index],
                                                                        output_keys[item_index]);
    }
    return {};
}

/**
 * The `m`-th label of a scan key (`secp256k1_silentpayments_recipient_label_create`); 0 is
 * BIP 352's change label.
 *
 * Tip: many labels may slow scanning down in some wallets, light clients among them; create the
 * change label alone, and hand out no labelled address and never the change label.
 *
 * @tparam Backend The key pair's backend, `backends::secp256k1`.
 * @param scan_key The scan key pair, whose context makes the label.
 * @param label_number The label's integer m.
 * @return The label; `invalid_state` moved from; `backend_failure` should the label's hash not
 * be a valid scalar, which happens with negligible probability.
 */
template <class Backend>
[[nodiscard]] boost::system::result<label> create_label(basic_keypair<Backend> const& scan_key,
                                                        std::uint32_t label_number) noexcept {
    secure::timing_guard const timing_scope;
    static_assert(
        webcpp::crypto::detail::secp256k1_refuses_others<families::secp256k1_silent_payments,
                                                         Backend>);
    using access = webcpp::crypto::detail::secp256k1_access;
    if (!access::keyed(scan_key)) {
        return error::invalid_state;
    }
    label created_label{};
    if (auto const created = webcpp::crypto::detail::secp256k1_silent_payments_engine::create_label(
            access::key_state(scan_key), label_number, created_label.point, created_label.tweak);
        !created) {
        return created.error();
    }
    return created_label;
}

/**
 * The spend key of a labelled address (`..._create_labeled_spend_pubkey`).
 *
 * @tparam Backend The backend, `backends::secp256k1`.
 * @param spend_key The recipient's spend key, without a label.
 * @param address_label The label, from `create_label`.
 * @return The labelled spend key; `invalid_point` for a label point that is not a point;
 * `invalid_public_key` when the key and the label sum to infinity.
 */
template <class Backend = default_backend_t<families::secp256k1_silent_payments>>
[[nodiscard]] boost::system::result<public_key> create_labeled_spend_key(
    public_key const& spend_key, label const& address_label) noexcept {
    secure::timing_guard const timing_scope;
    static_assert(
        webcpp::crypto::detail::secp256k1_refuses_others<families::secp256k1_silent_payments,
                                                         Backend>);
    using access = webcpp::crypto::detail::secp256k1_access;
    public_key labeled_key = access::make_public_key();
    if (auto const labeled =
            webcpp::crypto::detail::secp256k1_silent_payments_engine::labeled_spend_key(
                access::point(spend_key), address_label.point, access::point(labeled_key));
        !labeled) {
        return labeled.error();
    }
    return labeled_key;
}

/**
 * The previous outputs' summary (`secp256k1_silentpayments_recipient_prevouts_summary_create`) from
 * the eligible inputs' public keys.
 *
 * @tparam Backend The backend, `backends::secp256k1`.
 * @param smallest_outpoint The smallest outpoint of all the transaction's inputs, serialised.
 * @param taproot_input_keys The Taproot inputs' x-only keys.
 * @param plain_input_keys The other eligible inputs' keys.
 * @param pointer_space At least
 * `summary_workspace_size(taproot_input_keys.size(), plain_input_keys.size())` bytes; zero when the
 * function returns, whatever it returns.
 * @return The summary; `invalid_input_size` for no input key at all or a short workspace (an
 * `ARG_CHECK` in libsecp256k1); `invalid_public_key` when they sum to infinity or a Taproot
 * key does not parse (not a silent payment).
 */
template <class Backend = default_backend_t<families::secp256k1_silent_payments>>
[[nodiscard]] boost::system::result<previous_outputs_summary> make_previous_outputs_summary(
    std::span<std::uint8_t const, outpoint_size> smallest_outpoint,
    std::span<std::array<std::uint8_t, 32> const> taproot_input_keys,
    std::span<public_key const> plain_input_keys, workspace pointer_space) noexcept {
    secure::timing_guard const timing_scope;
    static_assert(
        webcpp::crypto::detail::secp256k1_refuses_others<families::secp256k1_silent_payments,
                                                         Backend>);
    // The carver first: it wipes the workspace on every return, a refusal's included.
    webcpp::crypto::detail::secp256k1_workspace pointer_carver(pointer_space);
    std::size_t const taproot_count = taproot_input_keys.size();
    std::size_t const plain_count = plain_input_keys.size();
    // libsecp256k1 checks the counts with ARG_CHECK, whose callback aborts: refused first here.
    if ((taproot_count == 0 && plain_count == 0) ||
        pointer_space.size() < summary_workspace_size(taproot_count, plain_count)) {
        return error::invalid_input_size;
    }
    using access = webcpp::crypto::detail::secp256k1_access;
    using engine = webcpp::crypto::detail::secp256k1_silent_payments_engine;
    // Arrays of no elements are nullptr, as libsecp256k1 requires of a side with no input.
    auto* const xonly_values = pointer_carver.take<engine::xonly_point>(taproot_count);
    auto* const xonly_pointers = pointer_carver.take<engine::xonly_point const*>(taproot_count);
    auto* const plain_pointers = pointer_carver.take<engine::point const*>(plain_count);
    if ((taproot_count != 0 && (xonly_values == nullptr || xonly_pointers == nullptr)) ||
        (plain_count != 0 && plain_pointers == nullptr)) {
        return error::invalid_input_size;
    }
    for (std::size_t item_index = 0; item_index < taproot_count; ++item_index) {
        if (!webcpp::crypto::detail::secp256k1_point_engine::parse_xonly(
                taproot_input_keys[item_index], xonly_values[item_index])) {
            return error::invalid_public_key;
        }
        xonly_pointers[item_index] = &xonly_values[item_index];
    }
    for (std::size_t item_index = 0; item_index < plain_count; ++item_index) {
        plain_pointers[item_index] = &access::point(plain_input_keys[item_index]);
    }
    auto made_summary = access::make_opaque<previous_outputs_summary>();
    if (!engine::make_summary(smallest_outpoint, std::span(xonly_pointers, taproot_count),
                              std::span(plain_pointers, plain_count),
                              access::native(made_summary))) {
        return error::invalid_public_key;
    }
    return made_summary;
}

/**
 * Scans a transaction's x-only outputs (`..._recipient_scan_outputs`) with the scan key pair
 * and the unlabelled spend key; `label_lookup` is called with a candidate label's 33 bytes
 * and returns a span over its tweak, in bytes the lookup owns, or `std::nullopt`, noexcept (no
 * labels: the default).
 *
 * Tip: a scan costs one ECDH per transaction, labels or not, which a light client must plan
 * for.
 *
 * @tparam Backend The key pair's backend, `backends::secp256k1`.
 * @tparam LabelLookup The lookup's type, `no_labels` by default.
 * @param scan_key The scan key pair.
 * @param spend_key The spend key, without a label.
 * @param inputs_summary The transaction's previous outputs' summary.
 * @param output_keys The transaction's x-only outputs, in their order.
 * @param found_outputs Where the found outputs go, at least as many entries as outputs.
 * @param pointer_space At least `scan_workspace_size(output_keys.size())` bytes; zero when the
 * function returns, whatever it returns.
 * @param label_lookup The lookup of the recipient's labels.
 * @return The number of outputs found, written to the front of `found_outputs` (at least as many
 * entries as outputs); `invalid_input_size` (no output key, `found_outputs` shorter than the
 * outputs, a short workspace); `invalid_state`; `invalid_public_key` (an output that is not an
 * x-only key); `backend_failure` should a hash not be a valid scalar, which happens with negligible
 * probability.
 */
template <class Backend, label_lookup LabelLookup = no_labels>
[[nodiscard]] boost::system::result<std::size_t> scan_outputs(
    basic_keypair<Backend> const& scan_key, public_key const& spend_key,
    previous_outputs_summary const& inputs_summary,
    std::span<std::array<std::uint8_t, 32> const> output_keys,
    std::span<found_output> found_outputs, workspace pointer_space,
    LabelLookup const& label_lookup = {}) noexcept {
    secure::timing_guard const timing_scope;
    static_assert(
        webcpp::crypto::detail::secp256k1_refuses_others<families::secp256k1_silent_payments,
                                                         Backend>);
    // The carver first: it wipes the workspace, the found tweaks in it, on every return.
    webcpp::crypto::detail::secp256k1_workspace pointer_carver(pointer_space);
    std::size_t const output_count = output_keys.size();
    // libsecp256k1 checks the count with ARG_CHECK, whose callback aborts: refused first here.
    if (output_count == 0 || found_outputs.size() < output_count ||
        pointer_space.size() < scan_workspace_size(output_count)) {
        return error::invalid_input_size;
    }
    using access = webcpp::crypto::detail::secp256k1_access;
    if (!access::keyed(scan_key)) {
        return error::invalid_state;
    }
    using engine = webcpp::crypto::detail::secp256k1_silent_payments_engine;
    auto* const output_values = pointer_carver.take<engine::xonly_point>(output_count);
    auto* const output_pointers = pointer_carver.take<engine::xonly_point const*>(output_count);
    auto* const found_values = pointer_carver.take<engine::found_output>(output_count);
    auto* const found_pointers = pointer_carver.take<engine::found_output*>(output_count);
    if (output_values == nullptr || output_pointers == nullptr || found_values == nullptr ||
        found_pointers == nullptr) {
        return error::invalid_input_size;
    }
    for (std::size_t item_index = 0; item_index < output_count; ++item_index) {
        if (!webcpp::crypto::detail::secp256k1_point_engine::parse_xonly(
                output_keys[item_index], output_values[item_index])) {
            return error::invalid_public_key;
        }
        output_pointers[item_index] = &output_values[item_index];
        found_values[item_index] = engine::found_output{};
        found_pointers[item_index] = &found_values[item_index];
    }
    std::uint32_t found_count = 0;
    std::span<engine::xonly_point const* const> const output_span(output_pointers, output_count);
    std::span<engine::found_output*> const found_span(found_pointers, output_count);
    boost::system::result<void> scanned;
    if constexpr (std::is_same_v<LabelLookup, no_labels>) {
        scanned =
            engine::scan(access::key_state(scan_key), access::native(inputs_summary),
                         access::point(spend_key), output_span, found_span, found_count, nullptr);
    } else {
        engine::label_lookup const lookup_context{
            .lookup_object = &label_lookup,
            .call_lookup = &webcpp::crypto::detail::secp256k1_call_label_lookup<LabelLookup>,
        };
        scanned = engine::scan(access::key_state(scan_key), access::native(inputs_summary),
                               access::point(spend_key), output_span, found_span, found_count,
                               &lookup_context);
    }
    if (!scanned) {
        return scanned.error();
    }
    for (std::size_t item_index = 0; item_index < found_count; ++item_index) {
        auto const& found_value = *found_pointers[item_index];
        auto& found_entry = found_outputs[item_index];
        engine::found_output_key(found_value, found_entry.output_key);
        std::ranges::copy(engine::found_tweak(found_value),
                          found_entry.spend_tweak.writable().begin());
        found_entry.label_point.reset();
        std::array<std::uint8_t, 33> label_bytes{};
        if (engine::found_label(found_value, label_bytes)) {
            found_entry.label_point = label_bytes;
        }
    }
    return std::size_t{found_count};
}

}  // namespace webcpp::crypto::curves::secp256k1::silent_payments

#endif  // WEBCPP_CRYPTO_CURVES_SECP256K1_SILENT_PAYMENTS_HPP
