// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// The defect selector of the capability concept tests (backend-concepts design D4, task 1.1's
// review I1): a stand-in engine is a class template over a `defect`, complete when the defect is
// none, and otherwise with exactly one operation missing, not noexcept or of another result, or
// with exactly one parameter of another shape (a size or a type the concept does not take).
// `rejects_every_defect` then shows that the concept takes the complete engine and refuses every
// defect of every operation and shape it lists, so that each requirement is shown to be checked.
//
// Operations and shapes are numbered by the stand-in, the shared state ones first: `move_op`,
// `reset_op` and `init_op`; a stand-in's own operations from `first_op`.

#ifndef WEBCPP_TEST_CRYPTO_SUPPORT_BACKEND_STAND_IN_HPP
#define WEBCPP_TEST_CRYPTO_SUPPORT_BACKEND_STAND_IN_HPP

#include <boost/system/result.hpp>

#include <cstddef>
#include <cstdint>
#include <span>
#include <type_traits>

namespace backend_stand_in {

/** An operation's result where it can fail and returns nothing. */
using result_void = boost::system::result<void>;
/** A view of bytes to write. */
using bytes = std::span<std::uint8_t>;
/** A view of bytes to read. */
using const_bytes = std::span<std::uint8_t const>;
/** A view of exactly `Size` bytes to read. */
template <std::size_t Size>
using fixed_input = std::span<std::uint8_t const, Size>;
/** A view of exactly `Size` bytes to write. */
template <std::size_t Size>
using fixed_output = std::span<std::uint8_t, Size>;

/** What is wrong with a stand-in, if anything. */
enum class flaw : std::uint8_t {
    none,          ///< The stand-in is complete.
    missing,       ///< The operation is absent.
    throwing,      ///< The operation is not noexcept.
    wrong_result,  ///< The operation returns another type.
    wrong_shape,   ///< The parameter has another size or type.
};

/** One defect: the operation or shape it hits, and how. */
struct defect {
    int target = -1;         ///< The operation's or shape's number.
    flaw kind = flaw::none;  ///< What is wrong with it.
};

/** The number of a state's `move`. */
inline constexpr int move_op = 0;
/** The number of a state's `reset`. */
inline constexpr int reset_op = 1;
/** The number of a keyed state's `init`. */
inline constexpr int init_op = 2;
/** The first number of a stand-in's own operations. */
inline constexpr int first_op = 3;

/** Whether operation `Target` is present under `Defect`. */
template <defect Defect, int Target>
inline constexpr bool present = Defect.target != Target || Defect.kind != flaw::missing;

/** Whether operation `Target` is noexcept under `Defect`. */
template <defect Defect, int Target>
inline constexpr bool nothrow = Defect.target != Target || Defect.kind != flaw::throwing;

/** Another result than `Result`: `bool` for `result<void>`, `result<void>` for any other. */
template <class Result>
using other_result = std::conditional_t<std::is_same_v<Result, result_void>, bool, result_void>;

/** Operation `Target`'s result under `Defect`: `Result`, or another one. */
template <defect Defect, int Target, class Result>
using result_of = std::conditional_t<Defect.target == Target && Defect.kind == flaw::wrong_result,
                                     other_result<Result>, Result>;

/** Shape `Target`'s parameter type under `Defect`: `Right`, or `Wrong`. */
template <defect Defect, int Target, class Right, class Wrong>
using shape_of =
    std::conditional_t<Defect.target == Target && Defect.kind == flaw::wrong_shape, Wrong, Right>;

/** A fixed view of `Size` bytes to read, or of one byte less under shape `Target`'s defect. */
template <defect Defect, int Target, std::size_t Size>
using sized_input = shape_of<Defect, Target, fixed_input<Size>, fixed_input<Size - 1>>;

/** A fixed view of `Size` bytes to write, or of one byte less under shape `Target`'s defect. */
template <defect Defect, int Target, std::size_t Size>
using sized_output = shape_of<Defect, Target, fixed_output<Size>, fixed_output<Size - 1>>;

/** The default value of `Result`, the stand-ins' every result. */
template <class Result>
constexpr Result done() noexcept {
    return Result();
}

/** The state of every stand-in. */
struct state_type {};

/** `move` and `reset`, each of which a defect may hit. */
template <defect Defect>
struct state_operations {
    using state = state_type;

    static result_of<Defect, move_op, void> move(
        state& /*target_state*/, state& /*source_state*/) noexcept(nothrow<Defect, move_op>)
        requires present<Defect, move_op>
    {
        return done<result_of<Defect, move_op, void>>();
    }

    static result_of<Defect, reset_op, void> reset(state& /*engine_state*/) noexcept(
        nothrow<Defect, reset_op>)
        requires present<Defect, reset_op>
    {
        return done<result_of<Defect, reset_op, void>>();
    }
};

/** `move`, `reset` and a one-key `init(state, key)`, each of which a defect may hit. */
template <defect Defect>
struct keyed_operations : state_operations<Defect> {
    static result_of<Defect, init_op, result_void> init(
        state_type& /*engine_state*/, const_bytes /*key_bytes*/) noexcept(nothrow<Defect, init_op>)
        requires present<Defect, init_op>
    {
        return done<result_of<Defect, init_op, result_void>>();
    }
};

/**
 * Whether `Satisfied<defect>::value` holds for the complete stand-in and fails for each of the
 * missing, throwing and wrong-result defects of every operation in `Operations`.
 */
template <template <defect> class Satisfied, int... Operations>
inline constexpr bool rejects_every_defect =
    Satisfied<defect{}>::value &&
    ((!Satisfied<defect{.target = Operations, .kind = flaw::missing}>::value &&
      !Satisfied<defect{.target = Operations, .kind = flaw::throwing}>::value &&
      !Satisfied<defect{.target = Operations, .kind = flaw::wrong_result}>::value) &&
     ...);

/**
 * Whether `Satisfied<defect>::value` holds for the complete stand-in and fails when any one of
 * `Operations` is missing: for the asynchronous operations, whose noexcept and result are the
 * completion token's, not the concept's.
 */
template <template <defect> class Satisfied, int... Operations>
inline constexpr bool rejects_every_absence =
    Satisfied<defect{}>::value &&
    (!Satisfied<defect{.target = Operations, .kind = flaw::missing}>::value && ...);

/** Whether `Satisfied<defect>::value` fails for the wrong-shape defect of every shape listed. */
template <template <defect> class Satisfied, int... Shapes>
inline constexpr bool rejects_every_shape =
    (!Satisfied<defect{.target = Shapes, .kind = flaw::wrong_shape}>::value && ...);

}  // namespace backend_stand_in

#endif  // WEBCPP_TEST_CRYPTO_SUPPORT_BACKEND_STAND_IN_HPP
