// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// browser_thenable_test's imports (--js-library): suspending imports, under JSPI a
// WebAssembly.Suspending each of the module's own imports, that return a thenable which is no
// Promise and has no finally, and a plain number. JSPI suspends on every result of a suspending
// import, waiting for it as a promise (V8, node 26.13: a microtask queued before the call runs
// before it returns), so suspension.js's wrapper must count both as suspensions and give main's
// activation back when they settle (final review A, N2).
addToLibrary({
    webcpp_test_thenable__async: true,
    webcpp_test_thenable: () => ({ then: (resolve) => resolve(7) }),
    webcpp_test_plain__async: true,
    webcpp_test_plain: () => 5,
});
