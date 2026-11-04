#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

#include "muParser.h"

// String functions: muParser expects signature value_type(const char_type*)
static mu::value_type StrFun1(const mu::char_type* a_sz)
{
    return a_sz ? (mu::value_type)std::char_traits<mu::char_type>::length(a_sz) : 0.0;
}

static mu::value_type StrFun2(const mu::char_type* a_sz, mu::value_type v)
{
    return a_sz ? (mu::value_type)std::char_traits<mu::char_type>::length(a_sz) + v : v;
}

static mu::value_type StrFun3(const mu::char_type* a_sz, mu::value_type v1, mu::value_type v2)
{
    return a_sz ? (mu::value_type)std::char_traits<mu::char_type>::length(a_sz) + v1 + v2 : (v1 + v2);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size == 0)
        return 0;

    // Carve: first byte selects bulk size, remainder is the expression.
    const int bulkSize = 1 + (int)(data[0] % 8); // 1..8 rows for bulk mode
    const uint8_t* exprData = data + 1;
    size_t exprLen = size - 1;

    std::string expr((const char*)exprData, exprLen);

    try
    {
        mu::Parser parser;

        // Define string functions reachable through ApplyStrFunc/cmFUNC path.
        parser.DefineFun(_T("s1"), StrFun1);
        parser.DefineFun(_T("s2"), StrFun2);
        parser.DefineFun(_T("s3"), StrFun3);

        // Define some bulk variables so the bulk code path has backing storage.
        static mu::value_type a_vals[8];
        static mu::value_type b_vals[8];
        for (int i = 0; i < 8; ++i) { a_vals[i] = (mu::value_type)i; b_vals[i] = (mu::value_type)(i + 1); }
        parser.DefineVar(_T("a"), &a_vals[0]);
        parser.DefineVar(_T("b"), &b_vals[0]);

        parser.SetExpr(expr);

        // Drive the bulk evaluation path -> ParseCmdCodeBulk.
        std::vector<mu::value_type> results((size_t)bulkSize, 0.0);
        parser.Eval(&results[0], bulkSize);
    }
    catch (mu::Parser::exception_type& e)
    {
        // expected parse/eval errors ignored
    }
    catch (...)
    {
        // ignore other library-raised exceptions
    }

    // Also exercise the non-bulk path (ParseCmdCode / ParseString).
    try
    {
        mu::Parser parser2;
        parser2.DefineFun(_T("s1"), StrFun1);
        parser2.DefineFun(_T("s2"), StrFun2);
        parser2.DefineFun(_T("s3"), StrFun3);
        static mu::value_type va = 1.0, vb = 2.0;
        parser2.DefineVar(_T("a"), &va);
        parser2.DefineVar(_T("b"), &vb);
        parser2.SetExpr(expr);
        parser2.Eval();
    }
    catch (mu::Parser::exception_type&)
    {
    }
    catch (...)
    {
    }

    return 0;
}