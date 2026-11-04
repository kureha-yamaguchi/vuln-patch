#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <AK/StringView.h>
#include <LibJS/Interpreter.h>
#include <LibJS/Lexer.h>
#include <LibJS/Parser.h>
#include <LibJS/Runtime/GlobalObject.h>
#include <stddef.h>
#include <stdint.h>

// First harness: most direct path from the fuzz entrypoint through the
// crash region. The recorded PoC ("-[]-[[]]-..." nested array/binary
// expressions) is passed byte-for-byte to JS::Lexer exactly as the
// reference harness does, preserving the bytes-to-API mapping so the seed
// stays valid.
//
// Root cause under study: during evaluation of a very deep tree of
// ArrayExpression / BinaryExpression nodes, IndexedProperties::append ->
// array_like_size dereferences a NonnullOwnPtr<IndexedPropertyStorage>
// whose backing JS::Shape/cell was swept by a garbage collection that ran
// inside Heap::allocate_cell (triggered by allocating the next Array).
// Any path that lets the GC free storage still referenced by an in-flight
// append is a sibling.
//
// Exploration beyond the reference harness: we drive the SAME parsed
// program through multiple fresh interpreters and multiple runs on the same
// interpreter, increasing allocation/GC pressure so the sweep-during-append
// window is hit along additional re-entrant paths.

static void run_once(JS::Program& program)
{
    auto vm = JS::VM::create();
    auto interpreter = JS::Interpreter::create<JS::GlobalObject>(*vm);
    interpreter->run(interpreter->global_object(), *program);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (size == 0)
        return 0;

    // Anchor: identical bytes-to-API mapping as the reference harness.
    auto js = AK::StringView(static_cast<const unsigned char*>(data), size);
    auto lexer = JS::Lexer(js);
    auto parser = JS::Parser(lexer);
    auto program = parser.parse_program();

    if (parser.has_errors())
        return 0;

    // Direct path (matches the original target): run the program once.
    run_once(*program);

    // Explore: re-run the same parsed AST on fresh interpreters. Each run
    // builds up and tears down heap state, provoking collect_garbage at
    // different points relative to the deeply-nested ArrayExpression
    // append loop -- exercising the same dereference-after-sweep root
    // cause along re-entrant allocation paths the single run may miss.
    run_once(*program);

    // Explore further: drive repeated execution on a single interpreter so
    // that accumulated garbage forces a sweep mid-append on a later pass.
    {
        auto vm = JS::VM::create();
        auto interpreter = JS::Interpreter::create<JS::GlobalObject>(*vm);
        for (int i = 0; i < 3; ++i)
            interpreter->run(interpreter->global_object(), *program);
    }

    return 0;
}