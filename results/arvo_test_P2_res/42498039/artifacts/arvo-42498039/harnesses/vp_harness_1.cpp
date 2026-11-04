/*
 * Copyright (c) 2020, the SerenityOS developers.
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

#include <AK/StringView.h>
#include <LibJS/Interpreter.h>
#include <LibJS/Lexer.h>
#include <LibJS/Parser.h>
#include <LibJS/Runtime/GlobalObject.h>
#include <stddef.h>
#include <stdint.h>

// A fixed driver script that pushes values through Array.prototype.flat /
// flatMap (the region the fix touched) and then compares the produced
// strings with the relational operators, which lands in abstract_relation.
static const char* s_driver_source =
    "try {\n"
    "  var __a = [];\n"
    "  for (var __i = 0; __i < 64; ++__i) __a.push(['s' + __i, [String(__i) + 'x', [__i]]]);\n"
    "  var __f = __a.flat(Infinity);\n"
    "  var __m = __a.flatMap(function (v, i) { return [v, String(i) < String(i + 1), [v]]; });\n"
    "  var __c = 0;\n"
    "  for (var __j = 1; __j < __f.length; ++__j) {\n"
    "    if (String(__f[__j - 1]) < String(__f[__j])) __c++;\n"
    "    if (String(__f[__j - 1]) >= String(__f[__j])) __c--;\n"
    "  }\n"
    "  for (var __k = 1; __k < __m.length; ++__k) {\n"
    "    if (String(__m[__k - 1]) <= String(__m[__k])) __c++;\n"
    "    if (String(__m[__k - 1]) > String(__m[__k])) __c--;\n"
    "  }\n"
    "  __f.sort(); __m.map(String).sort(function (x, y) { return x < y ? -1 : (x > y ? 1 : 0); });\n"
    "  var __o = { length: 5, 0: 'b', 2: ['a', 'c'], 4: 'z' };\n"
    "  Array.prototype.flat.call(__o, 2);\n"
    "  Array.prototype.flatMap.call(__o, function (v) { return [String(v) < 'm', v]; });\n"
    "} catch (e) {}\n";

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    // Same bytes-to-API mapping as the reference harness.
    auto js = StringView(static_cast<const unsigned char*>(data), size);
    auto lexer = JS::Lexer(js);
    auto parser = JS::Parser(lexer);
    auto program = parser.parse_program();
    if (parser.has_errors())
        return 0;

    auto vm = JS::VM::create();
    auto interpreter = JS::Interpreter::create<JS::GlobalObject>(*vm);

    // 1) Run the fuzzed program directly (anchor path).
    interpreter->run(interpreter->global_object(), *program);
    if (vm->exception())
        vm->clear_exception();

    // 2) Exercise the patched flat/flatMap region in the same realm, after the
    //    fuzzed program may have mutated prototypes / globals.
    {
        auto driver_view = StringView(s_driver_source);
        auto driver_lexer = JS::Lexer(driver_view);
        auto driver_parser = JS::Parser(driver_lexer);
        auto driver_program = driver_parser.parse_program();
        if (!driver_parser.has_errors()) {
            interpreter->run(interpreter->global_object(), *driver_program);
            if (vm->exception())
                vm->clear_exception();
        }
    }

    // 3) Re-run the fuzzed program in the same interpreter (re-entrant use,
    //    more heap pressure / GC between allocations).
    interpreter->run(interpreter->global_object(), *program);
    if (vm->exception())
        vm->clear_exception();

    return 0;
}