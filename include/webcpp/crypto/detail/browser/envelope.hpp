// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

/**
 The browser backend's settled promises (design D3, D8, D9): the envelope of webcrypto.js's table
 that every operation's promise fulfils with, the mapping of its error to crypto's, and the
 asynchronous wait, `async_settle`, through webcpp::asio's `browser::async_await`. The synchronous
 wait is suspension.hpp's `wait`. Emscripten only.
*/
#ifndef WEBCPP_CRYPTO_DETAIL_BROWSER_ENVELOPE_HPP
#define WEBCPP_CRYPTO_DETAIL_BROWSER_ENVELOPE_HPP

#ifndef __EMSCRIPTEN__
#error \
    "webcpp::crypto: backends::browser is WebCrypto in a browser or node, on Emscripten only; on this target use the family's default backend"
#else

#include <webcpp/crypto/detail/async_access.hpp>
#include <webcpp/crypto/detail/browser/suspension.hpp>
#include <webcpp/crypto/error.hpp>

#include <webcpp/asio/any_io_executor.hpp>
#include <webcpp/asio/append.hpp>
#include <webcpp/asio/browser/async_await.hpp>
#include <webcpp/asio/cancellation_state.hpp>
#include <webcpp/asio/compose.hpp>
#include <webcpp/asio/error.hpp>
#include <webcpp/asio/execution_context.hpp>
#include <webcpp/asio/io_context.hpp>
#include <webcpp/asio/post.hpp>
#include <webcpp/asio/query.hpp>
#include <webcpp/asio/strand.hpp>

#include <boost/system/errc.hpp>
#include <boost/system/error_code.hpp>
#include <boost/system/result.hpp>

#include <emscripten/val.h>

#include <cstddef>
#include <cstdint>
#include <memory>
#include <span>
#include <type_traits>
#include <utility>

extern "C" {
/** 1 when the envelope `envelope_handle` holds a value, 0 when it holds an error (webcrypto.js). */
int webcpp_crypto_envelope_ok(int envelope_handle) noexcept;
/** The envelope's error, a `dom_error`'s value (webcrypto.js). */
int webcpp_crypto_envelope_error(int envelope_handle) noexcept;
/**
 Copies at most `capacity` bytes of the envelope's value, from its byte `offset` on, to `output`
 and returns how many it copied; 0 when the value holds no bytes there (webcrypto.js).
*/
int webcpp_crypto_envelope_copy(int envelope_handle, int offset, std::uint8_t* output,
                                int capacity) noexcept;
/** How many bytes the envelope's value holds; 0 for none (webcrypto.js). */
int webcpp_crypto_envelope_size(int envelope_handle) noexcept;
/** The handle of the key the envelope's value names (an import, a generation), else 0. */
int webcpp_crypto_envelope_key(int envelope_handle) noexcept;
/**
 Releases the envelope `envelope_handle`, or, when its promise has not settled yet, abandons it:
 its envelope is dropped when it settles (webcrypto.js).
*/
void webcpp_crypto_envelope_release(int envelope_handle) noexcept;
/**
 Takes the pending promise `promise_handle` out of webcrypto.js's table and returns, as an embind
 handle, a promise that stores its envelope under the same handle and fulfils with it.
*/
emscripten::EM_VAL webcpp_crypto_promise_value(int promise_handle) noexcept;
/** 1 when the runtime has `crypto.subtle`, else 0 (webcrypto.js). */
int webcpp_crypto_has_subtle() noexcept;
}

namespace webcpp::crypto::detail::browser {

/**
 The error a settled envelope holds: the name of WebCrypto's `DOMException` (or another error's),
 or `no_subtle`, a runtime without `crypto.subtle`. The values are webcrypto.js's.
*/
enum class dom_error : unsigned char {
    /** No error: the envelope holds a value. */
    none = 0,
    /** `OperationError`. */
    operation = 1,
    /** `NotSupportedError`. */
    not_supported = 2,
    /** `DataError`. */
    data = 3,
    /** `InvalidAccessError`. */
    invalid_access = 4,
    /** Any other name, or a value thrown that is not an error. */
    other = 5,
    /** The runtime has no `crypto.subtle` (an insecure context, a worker without it). */
    no_subtle = 6,
};

/** The operation whose envelope is mapped (design D8's rows). */
enum class operation_kind : unsigned char {
    /** AES-GCM's seal. */
    seal,
    /** AES-GCM's open. */
    open,
    /** A signature. */
    sign,
    /** A verification. */
    verify,
    /** X25519's agreement. */
    agree_x25519,
    /** P-256's agreement. */
    agree_p256,
    /** A cipher's key imported (`from_key`). */
    import_key,
    /** A key pair imported from its secret (`from_secret`). */
    import_secret,
    /** A key pair the backend draws (`generate`). */
    generate,
};

/**
 Design D8's table: the error a failed envelope of `operation` gives. A runtime without
 `crypto.subtle` and `NotSupportedError` are `errc::not_supported` for every operation; anything
 not named is `backend_failure`.

 @param operation The operation. @param failure The envelope's error, not `none`.
 @return The error code.
*/
[[nodiscard]] inline boost::system::error_code map_error(operation_kind operation,
                                                         dom_error failure) noexcept {
    switch (failure) {
        case dom_error::not_supported:
        case dom_error::no_subtle: return make_error_code(boost::system::errc::not_supported);
        case dom_error::operation:
            switch (operation) {
                case operation_kind::open: return error::authentication_failed;
                case operation_kind::agree_x25519: return error::weak_public_key;
                case operation_kind::verify: return error::invalid_signature;
                case operation_kind::import_key:
                case operation_kind::import_secret:
                case operation_kind::generate:
                    return make_error_code(boost::system::errc::not_supported);
                default: return error::backend_failure;
            }
        case dom_error::data:
        case dom_error::invalid_access:
            switch (operation) {
                case operation_kind::seal:
                case operation_kind::open: return error::invalid_input_size;
                case operation_kind::agree_x25519:
                case operation_kind::agree_p256: return error::invalid_public_key;
                // A public key the runtime refuses at importKey (DataError) verifies nothing, as
                // on a native backend, which takes any 32 bytes as A and refuses the signature
                // (one program, one answer on every target). InvalidAccessError is a key used for
                // what it was not imported for: the library's defect, not a signature's verdict.
                case operation_kind::verify:
                    return failure == dom_error::data ? error::invalid_signature
                                                      : error::backend_failure;
                case operation_kind::import_key: return error::invalid_key_size;
                case operation_kind::import_secret: return error::invalid_secret_key;
                default: return error::backend_failure;
            }
        default: return error::backend_failure;
    }
}

/**
 A settled promise's envelope, read from webcrypto.js's table by its handle and released when it
 is destroyed.
*/
class envelope {
public:
    /** The envelope `envelope_handle`, which this object releases. */
    explicit envelope(std::uint32_t envelope_handle) noexcept : handle_(envelope_handle) {}

    /** Releases the envelope. */
    ~envelope() { webcpp_crypto_envelope_release(static_cast<int>(handle_)); }

    /** Not copyable: one object releases the envelope. */
    envelope(envelope const&) = delete;
    /** Not copy-assignable. */
    envelope& operator=(envelope const&) = delete;
    /** Not movable: the envelope lives where it is read. */
    envelope(envelope&&) = delete;
    /** Not move-assignable. */
    envelope& operator=(envelope&&) = delete;

    /** Whether the envelope holds a value. */
    [[nodiscard]] bool ok() const noexcept {
        return webcpp_crypto_envelope_ok(static_cast<int>(handle_)) != 0;
    }

    /** The envelope's error: `dom_error::none` when it holds a value. */
    [[nodiscard]] dom_error error_name() const noexcept {
        return static_cast<dom_error>(webcpp_crypto_envelope_error(static_cast<int>(handle_)));
    }

    /**
     Copies the value's bytes from its byte `offset` on, at most `output.size()`.

     @param output Where the bytes go. @param offset The first byte copied.
     @return How many bytes were copied.
    */
    [[nodiscard]] std::size_t copy_bytes(std::span<std::uint8_t> output,
                                         std::size_t offset = 0) const noexcept {
        return static_cast<std::size_t>(
            webcpp_crypto_envelope_copy(static_cast<int>(handle_), static_cast<int>(offset),
                                        output.data(), static_cast<int>(output.size())));
    }

    /** How many bytes the value holds: 0 for none. @return The size. */
    [[nodiscard]] std::size_t size() const noexcept {
        return static_cast<std::size_t>(webcpp_crypto_envelope_size(static_cast<int>(handle_)));
    }

    /** The handle of the key the value names, for an import or a generation; 0 otherwise. */
    [[nodiscard]] std::uint32_t key_handle() const noexcept {
        return static_cast<std::uint32_t>(webcpp_crypto_envelope_key(static_cast<int>(handle_)));
    }

private:
    std::uint32_t handle_;
};

/** What an executor's context is, as its type tells: an `io_context`, unknown, or another. */
enum class context_kind : unsigned char {
    /** An `io_context` (or a type derived from it): accepted at compile time. */
    io_context,
    /** A type-erased executor's `execution_context`: checked at run time. */
    erased,
    /**
     Another context (a `thread_pool`'s), or an executor whose context cannot be queried (an
     executor of the older model, as `main_thread_context`'s): refused at compile time.
    */
    other,
};

/**
 What the context of `Executor` is, by its type (hash's ruling R73, design D9): its
 `execution::context` queried; an executor that cannot be queried is of the older model, which
 `browser::async_await` does not take, and is another.
*/
template <class Executor>
constexpr context_kind context_kind_of() noexcept {
    if constexpr (requires(Executor const& completion_executor) {
                      webcpp::asio::query(completion_executor, webcpp::asio::execution::context);
                  }) {
        using context = std::remove_cvref_t<decltype(webcpp::asio::query(
            std::declval<Executor const&>(), webcpp::asio::execution::context))>;
        if constexpr (std::is_base_of_v<webcpp::asio_backend::io_context, context>) {
            return context_kind::io_context;
        } else if constexpr (std::is_same_v<webcpp::asio::execution_context, context>) {
            return context_kind::erased;
        } else {
            return context_kind::other;
        }
    } else {
        return context_kind::other;
    }
}

/** An `io_context`'s executor with the standard allocator and the property bits `Bits`. */
template <std::uintptr_t Bits>
using io_context_executor_with =
    webcpp::asio_backend::io_context::basic_executor_type<std::allocator<void>, Bits>;

/**
 Whether the type-erased `completion_executor` holds an `io_context`'s executor of one of the bits
 `Bits...`, or a strand over one.
*/
template <class Executor, std::uintptr_t... Bits>
bool targets_io_context(Executor const& completion_executor,
                        std::integer_sequence<std::uintptr_t, Bits...> /*bit_sequence*/) noexcept {
    return ((completion_executor.template target<io_context_executor_with<Bits>>() != nullptr) ||
            ...) ||
           ((completion_executor
                 .template target<webcpp::asio::strand<io_context_executor_with<Bits>>>() !=
             nullptr) ||
            ...);
}

/**
 Whether `completion_executor` completes on an `io_context`, as hash's `backends::webcrypto` asks
 (ruling R73): a concrete executor whose context is one; a strand, through the executor it wraps;
 a type-erased executor that holds an `io_context`'s executor with the standard allocator and any
 property, a strand over one, or a type-erased strand, recursively. Anything else is false, among
 it a type-erased `main_thread_context`'s executor.

 @param completion_executor The executor. @return Whether it completes on an io_context.
*/
template <class Executor>
bool completes_on_io_context(Executor const& completion_executor) noexcept {
    constexpr auto kind = context_kind_of<Executor>();
    if constexpr (kind == context_kind::io_context) {
        return true;
    } else if constexpr (kind == context_kind::erased &&
                         requires { completion_executor.get_inner_executor(); }) {
        return completes_on_io_context(completion_executor.get_inner_executor());
    } else if constexpr (kind == context_kind::erased && requires {
                             completion_executor.template target<webcpp::asio::any_io_executor>();
                         }) {
        using strand = webcpp::asio::strand<webcpp::asio::any_io_executor>;
        auto const* const nested_strand = completion_executor.template target<strand>();
        if (nested_strand == nullptr) {
            return targets_io_context(completion_executor,
                                      std::make_integer_sequence<std::uintptr_t, 8>{});
        }
        webcpp::asio::any_io_executor inner_executor = nested_strand->get_inner_executor();
        for (auto const* deeper_strand = inner_executor.template target<strand>();
             deeper_strand != nullptr; deeper_strand = inner_executor.template target<strand>()) {
            inner_executor = deeper_strand->get_inner_executor();
        }
        return targets_io_context(inner_executor, std::make_integer_sequence<std::uintptr_t, 8>{});
    } else {
        return false;
    }
}

/**
 Stops the build for an executor whose context is known not to be an `io_context` (design D9): the
 promise settles on the JavaScript event loop, which an `io_context`'s run returns to.
*/
template <class Executor>
constexpr void require_io_context_executor() noexcept {
    static_assert(context_kind_of<Executor>() != context_kind::other,
                  "webcpp::crypto: the browser's asynchronous calls need an io_context's executor: "
                  "WebCrypto's promise settles on the JavaScript event loop, which an io_context "
                  "run on the calling thread returns to; pass that io_context's executor, not a "
                  "main_thread_context's or a thread_pool's.");
}

/**
 The composed operation of `async_settle`: starts the promise, awaits it through
 `browser::async_await`, and completes with `finish`'s result. A refusal of `start` completes,
 posted, with its error and the empty value, before any WebCrypto call, the outputs untouched; its
 last refusal, a runtime without WebCrypto, fails them as a rejected operation does. Every
 cancellation type the handler's slot emits completes at once with `operation_aborted` and the empty
 value; the promise's envelope is then abandoned, dropped when it settles. Once the promise started,
 every completion with an error that `finish` did not give (a cancellation, a defect of the promise)
 calls `fail`, which zeroes the caller's outputs.

 @tparam Value The completion's value, `void` for none.
*/
template <class Value, class Executor, class Start, class Finish, class Fail>
class settle_operation {
    /** The posted refusal's mark: its undefined value is made where the refusal runs. */
    struct another_thread {};

public:
    /** The operation, with the executor its promise is awaited on. */
    settle_operation(Executor completion_executor, Start start, Finish finish, Fail fail)
        : executor_(std::move(completion_executor)),
          start_(std::move(start)),
          finish_(std::move(finish)),
          fail_(std::move(fail)) {}

    /** Moves the operation; the source names no promise. */
    settle_operation(settle_operation&& moved_source) noexcept(
        std::is_nothrow_move_constructible_v<Executor> &&
        std::is_nothrow_move_constructible_v<Start> &&
        std::is_nothrow_move_constructible_v<Finish> && std::is_nothrow_move_constructible_v<Fail>)
        : executor_(std::move(moved_source.executor_)),
          start_(std::move(moved_source.start_)),
          finish_(std::move(moved_source.finish_)),
          fail_(std::move(moved_source.fail_)),
          handle_(std::exchange(moved_source.handle_, 0)) {}

    /**
     Abandons a promise still in flight: an io_context destroyed before the promise settled
     destroys its handler without calling it (review 2 I3), and the envelope, which may hold a
     secret, is dropped when the promise settles.
    */
    ~settle_operation() {
        if (handle_ != 0) {
            webcpp_crypto_envelope_release(static_cast<int>(handle_));
        }
    }

    /** Not copyable: one operation names its promise. */
    settle_operation(settle_operation const&) = delete;
    /** Not copy-assignable. */
    settle_operation& operator=(settle_operation const&) = delete;
    /** Not move-assignable. */
    settle_operation& operator=(settle_operation&&) = delete;

    /** The initiation: the executor's check, `start`, then the wait for the promise. */
    template <class Self>
    void operator()(Self& self) {
        self.reset_cancellation_state(webcpp::asio::enable_total_cancellation());
        // A copy: moving self moves this operation, its executor with it, before the call reads
        // its argument, and a type-erased executor moved from is empty.
        Executor const completion_executor = executor_;
        if (!completes_on_io_context(completion_executor)) {
            webcpp::asio::post(
                completion_executor,
                webcpp::asio::append(std::move(self),
                                     make_error_code(boost::system::errc::invalid_argument),
                                     emscripten::val::undefined()));
            return;
        }
        if (!webcpp::asio::browser::on_context_thread(completion_executor)) {
            // An io_context another thread made, which webcpp::asio runs only there: refused
            // before the promise starts in this thread's realm, which that thread cannot reach
            // (final review A, M3); posted there with the handler's associated allocator and
            // executor, as every other completion is, its undefined value made where it runs.
            webcpp::asio::post(
                completion_executor,
                webcpp::asio::append(std::move(self),
                                     make_error_code(boost::system::errc::invalid_argument),
                                     another_thread{}));
            return;
        }
        boost::system::result<std::uint32_t> const started = start_();
        if (!started) {
            // A runtime without WebCrypto (an AudioWorkletGlobalScope, which has no timers
            // either): the start's last refusal, after each refusal of the inputs and of the key,
            // which leave the outputs untouched (final review A, M2); posted, with no promise to
            // wait for, so that the loop needs no wait to deliver it (the foundation's task 4.4),
            // the outputs failed as a rejected operation fails them.
            // An error_code's own comparison, not the error_condition one, which brings in
            // Boost.System's interoperation with std::error_category (fix-wave re-review, I3).
            if (started.error() == make_error_code(boost::system::errc::not_supported) &&
                webcpp_crypto_has_subtle() == 0) {
                fail_();
            }
            webcpp::asio::post(completion_executor,
                               webcpp::asio::append(std::move(self), started.error(),
                                                    emscripten::val::undefined()));
            return;
        }
        if (started.unsafe_value() == 0) {
            // No promise: webcrypto.js's glue failed to start one (final review A, M4), a
            // backend's failure, posted, the outputs failed as a rejected operation fails them.
            fail_();
            webcpp::asio::post(
                completion_executor,
                webcpp::asio::append(std::move(self), make_error_code(error::backend_failure),
                                     emscripten::val::undefined()));
            return;
        }
        handle_ = started.unsafe_value();
        auto promise =
            emscripten::val::take_ownership(webcpp_crypto_promise_value(static_cast<int>(handle_)));
        webcpp::asio::browser::async_await(completion_executor, std::move(promise),
                                           std::move(self));
    }

    /** The refusal of another thread's io_context, run on that thread, its value made there. */
    template <class Self>
    void operator()(Self& self, boost::system::error_code code, another_thread /*refusal*/) {
        (*this)(self, code, emscripten::val::undefined());
    }

    /** The settlement, the cancellation, or a posted refusal (the executor's, `start`'s). */
    template <class Self>
    void operator()(Self& self, boost::system::error_code code, emscripten::val const& /*value*/) {
        if (code) {
            if (handle_ != 0) {
                webcpp_crypto_envelope_release(static_cast<int>(std::exchange(handle_, 0)));
                fail_();
            }
            if (code == webcpp::asio::browser::error::promise_rejected) {
                code = error::backend_failure;
            }
            complete_with(self, code);
            return;
        }
        envelope const settled(handle_);
        handle_ = 0;
        if constexpr (std::is_void_v<Value>) {
            auto const finished = finish_(settled);
            self.complete(finished ? boost::system::error_code{} : finished.error());
        } else {
            // finish_ writes the value; an instantiation whose finish_ ignores it is not a
            // reason to make it const for every other one.
            // NOLINTNEXTLINE(misc-const-correctness)
            auto value = async_access::empty<Value>();
            auto const finished = finish_(settled, value);
            if (!finished) {
                self.complete(finished.error(), async_access::empty<Value>());
                return;
            }
            self.complete(boost::system::error_code{}, std::move(value));
        }
    }

private:
    template <class Self>
    static void complete_with(Self& self, boost::system::error_code code) {
        if constexpr (std::is_void_v<Value>) {
            self.complete(code);
        } else {
            self.complete(code, async_access::empty<Value>());
        }
    }

    Executor executor_;
    Start start_;
    Finish finish_;
    Fail fail_;
    std::uint32_t handle_ = 0;
};

/** The completion signature of `async_settle` for `Value`. */
template <class Value>
struct settle_signature {
    /** `void(error_code, Value)`. */
    using type = void(boost::system::error_code, Value);
};

/** `void(error_code)` for an operation without a value. */
template <>
struct settle_signature<void> {
    /** `void(error_code)`. */
    using type = void(boost::system::error_code);
};

/** Nothing to zero: the `fail` of an operation whose outputs are its completion's value alone. */
struct no_outputs {
    /** Does nothing. */
    void operator()() const noexcept {}
};

/**
 The asynchronous wait of an operation (design D9): `start()` checks what the operation needs
 before WebCrypto (the key's thread, a guard) and starts the WebCrypto promise, giving its handle
 or the refusal, which completes, posted, with its error and the caller's outputs untouched; on its
 settlement `finish(envelope, value)` fills the completion's value (or
 `finish(envelope)` for `void`) and gives a `boost::system::result<void>`; an error completes with
 the empty value. The completion is posted, never inline; a cancellation through the handler's slot
 (terminal, partial or total) completes at once with `operation_aborted` and the empty value. The
 executor's context must be an `io_context`: a concrete executor of another stops the build, a
 type-erased one completes with `errc::invalid_argument`, posted. That `io_context` is run on the
 calling thread: the promise starts in the calling thread's realm, whose table holds its envelope,
 and the completion reads the envelope where it runs. With pthreads, an `io_context` another thread
 made (webcpp::asio runs one only on that thread) completes there with `errc::invalid_argument`,
 posted, refused before the promise would start in the calling thread's realm, which that thread
 cannot reach (final review A, M3). Once the promise started, a completion with an
 error that `finish` did not give (a cancellation, a defect) calls `fail()`, which zeroes the
 caller's outputs that are not the completion's value (an AEAD's data).

 @tparam Value The completion's value, `void` for none.
 @param completion_executor The io_context's executor. @param start The promise's start.
 @param finish The envelope's reading. @param fail The outputs' zeroing.
 @param completion_token The completion token.
 @return What the completion token's `async_result` gives.
*/
template <class Value, class Executor, class Start, class Finish, class Fail, class CompletionToken>
auto async_settle(Executor const& completion_executor, Start start, Finish finish, Fail fail,
                  CompletionToken&& completion_token) {
    require_io_context_executor<Executor>();
    return webcpp::asio::async_compose<CompletionToken, typename settle_signature<Value>::type>(
        settle_operation<Value, Executor, Start, Finish, Fail>(
            completion_executor, std::move(start), std::move(finish), std::move(fail)),
        completion_token, completion_executor);
}

/** `async_settle` for an operation whose outputs are its completion's value alone. */
template <class Value, class Executor, class Start, class Finish, class CompletionToken>
auto async_settle(Executor const& completion_executor, Start start, Finish finish,
                  CompletionToken&& completion_token) {
    return async_settle<Value>(completion_executor, std::move(start), std::move(finish),
                               no_outputs{}, std::forward<CompletionToken>(completion_token));
}

/** `async_settle` for an operation that completes without a value, `void(error_code)`. */
template <class Executor, class Start, class Finish, class CompletionToken>
auto async_settle_void(Executor const& completion_executor, Start start, Finish finish,
                       CompletionToken&& completion_token) {
    return async_settle<void>(completion_executor, std::move(start), std::move(finish),
                              std::forward<CompletionToken>(completion_token));
}

}  // namespace webcpp::crypto::detail::browser

#endif

#endif
