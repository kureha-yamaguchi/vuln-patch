/*
 * Sibling-bug harness for the use-after-poison reached via
 * JS::abstract_relation -> AK::String copy of a GC-allocated PrimitiveString.
 *
 * Root cause: during comparison operators (less_than / greater_than / ...),
 * abstract_relation pulls a reference to an AK::String owned by a JS
 * PrimitiveString GC cell. The copy constructor of AK::String / RefPtr
 * locks and ref-counts the StringImpl, which may live in a HeapBlock that has
 * been poisoned/freed by the collector, giving a use-after-poison in
 * AK::Atomic::fetch_or.
 *
 * Anchor: keep the exact bytes->StringView->Lexer->Parser->Interpreter::run
 * mapping of the reference harness so the recorded PoC remains a valid seed.
 *
 * Explore: after running the program once (the direct crash path), re-run the
 * SAME parsed program through a freshly created interpreter, which drives the
 * comparison call paths again against a potentially different heap layout, and
 * exercises re-entrant use of the same AST nodes / string cells. The fuzzer's
 * mutations of the PoC will vary which comparison operators and operand types
 * reach abstract_relation -> AK::String::String.
 */

#include <AK/StringView.h>
#include <LibJS/Interpreter.h>
#include <LibJS/Lexer.h>
#include <LibJS/Parser.h>
#include <LibJS/Runtime/GlobalObject.h>
#include <stddef.h>
#include <stdint.h>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    // 1) Carve the input EXACTLY as the reference harness does: the whole
    //    buffer is the JS source. No length prefix, no re-encoding.
    auto js = StringView(static_cast<const unsigned char*>(data), size);

    // Parse once; the AST (and its string literals, which become
    // PrimitiveString GC cells on execution) is what we drive repeatedly.
    auto lexer = JS::Lexer(js);
    auto parser = JS::Parser(lexer);
    auto program = parser.parse_program();
    if (parser.has_errors())
        return 0;

    // 2a) Direct route: the original crash path. A single interpreter run
    //     evaluates BinaryExpression comparisons -> less_than/greater_than ->
    //     abstract_relation -> AK::String copy of the operand strings.
    {
        auto vm = JS::VM::create();
        auto interpreter = JS::Interpreter::create<JS::GlobalObject>(*vm);
        interpreter->run(interpreter->global_object(), *program);
    }

    // 2b) Explore: re-run the SAME program on a brand-new VM/interpreter.
    //     This re-enters execute_statement/BinaryExpression::execute and the
    //     comparison helpers against a fresh heap, so string cells get
    //     re-allocated/collected along a different timeline. Any operand-to-
    //     AK::String path that the fix did not harden can surface here as the
    //     same lock/fetch_or on a reclaimed StringImpl.
    {
        auto vm = JS::VM::create();
        auto interpreter = JS::Interpreter::create<JS::GlobalObject>(*vm);
        interpreter->run(interpreter->global_object(), *program);

        // A second run on the same interpreter exercises repeated / re-entrant
        // use of the shared AST string literals within one VM lifetime.
        interpreter->run(interpreter->global_object(), *program);
    }

    return 0;
}