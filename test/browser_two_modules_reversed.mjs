// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// The pre-js of browser_two_modules_reversed: the second instance's runtime starts first, so that
// its suspension library restores WebAssembly's functions before the first one's
// (browser_two_modules.mjs; review 1 fix N4).
globalThis.__webcppCryptoTwoModulesReversed = true;
