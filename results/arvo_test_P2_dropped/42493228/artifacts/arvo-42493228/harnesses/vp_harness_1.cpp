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

// Sibling-bug probe for the Array/ArrayPrototype IndexedProperties lifetime
// issue. The crash observed was a heap-use-after-free inside
// IndexedProperties::array_like_size() reached from ArrayExpression::execute()
// via append(), after a garbage-collection sweep freed the backing storage
// while an Array was still live on the native stack (the Array/ArrayPrototype
// initialize() split that the fix introduced touches this path).
//
// Anchor: keep the reference harness's exact bytes->StringView->Lexer->Parser
// mapping so the recorded PoC remains a valid seed. Diverge by running the
// program a SECOND time through a fresh interpreter sharing the same VM and
// heap, forcing additional allocation/collection churn around the same parsed
// AST that drives ArrayExpression::execute() -> IndexedProperties::append().

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    // 1) Carve input exactly as the reference harness does: the whole buffer is
    //    JS source text, no length prefix, no re-encoding.
    auto js = AK::StringView(static_cast<const unsigned char*>(data), size);

    auto lexer = JS::Lexer(js);
    auto parser = JS::Parser(lexer);
    auto program = parser.parse_program();
    if (parser.has_errors())
        return 0;

    // 2) Drive the parsed program into the touched region through the real
    //    public API (Interpreter::run -> Program::execute -> ... ->
    //    ArrayExpression::execute -> IndexedProperties::append).
    auto vm = JS::VM::create();

    {
        auto interpreter = JS::Interpreter::create<JS::GlobalObject>(*vm);
        interpreter->run(interpreter->global_object(), *program);
    }

    // 3) Explore a sibling route: re-run the SAME AST on a fresh global object /
    //    interpreter built on the same VM & heap. This provokes extra
    //    allocation and garbage-collection activity around the Array objects
    //    created during ArrayExpression::execute(), exercising the same
    //    IndexedPropertyStorage lifetime along a path the single-run reference
    //    harness never takes.
    {
        auto interpreter2 = JS::Interpreter::create<JS::GlobalObject>(*vm);
        interpreter2->run(interpreter2->global_object(), *program);
    }

    return 0;
}