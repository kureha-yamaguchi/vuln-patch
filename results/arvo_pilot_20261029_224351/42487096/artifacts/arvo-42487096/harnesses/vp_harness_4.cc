#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

#include "muParser.h"

// String functions matching mu::strfun_type1/2/3 signatures.
// These exercise the cmFUNC_STR / ApplyStrFunc path that feeds into the
// bytecode interpreter (ParseCmdCode -> ParseCmdCodeBulk region).
static mu::value_type StrFun1(const mu::char_type* a_szMsg) {
    if (!a_szMsg) return 0.0;
    double sum = 0.0;
    for (const mu::char_type* p = a_szMsg; *p; ++p) sum += (double)*p;
    return sum;
}

static mu::value_type StrFun2(const mu::char_type* a_szMsg, mu::value_type v) {
    double sum = v;
    if (a_szMsg) for (const mu::char_type* p = a_szMsg; *p; ++p) sum += (double)*p;
    return sum;
}

static mu::value_type StrFun3(const mu::char_type* a_szMsg,
                              mu::value_type v1, mu::value_type v2) {
    double sum = v1 + v2;
    if (a_szMsg) for (const mu::char_type* p = a_szMsg; *p; ++p) sum += (double)*p;
    return sum;
}

// A couple of ordinary numeric functions to vary argc in the bytecode.
static mu::value_type Fun0() { return 42.0; }
static mu::value_type Fun1(mu::value_type a) { return a + 1.0; }
static mu::value_type Fun2(mu::value_type a, mu::value_type b) { return a - b; }

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Build a NUL-terminated expression string from the fuzz bytes, matching
    // the shape of the recorded PoC: comma-separated ("...") string literals.
    // We feed the raw bytes directly as the expression so the fuzzer can
    // discover string-function / comma-operator / bytecode-stack interactions.
    std::string expr(reinterpret_cast<const char*>(data), size);

    try {
        mu::Parser parser;

        // Register string functions via the real public API.
        // DefineStrFunc is the correct entry point for strfun_typeN.
        parser.DefineStrFunc(_T("s1"), StrFun1);
        parser.DefineStrFunc(_T("s2"), StrFun2);
        parser.DefineStrFunc(_T("s3"), StrFun3);

        // Register plain numeric functions to vary the stack behaviour.
        parser.DefineFun(_T("f0"), Fun0);
        parser.DefineFun(_T("f1"), Fun1);
        parser.DefineFun(_T("f2"), Fun2);

        // A couple of variables so cmVAR / cmASSIGN paths are reachable.
        static mu::value_type a = 1.0, b = 2.0, c = 3.0;
        parser.DefineVar(_T("a"), &a);
        parser.DefineVar(_T("b"), &b);
        parser.DefineVar(_T("c"), &c);

        parser.SetExpr(expr);

        // Eval() -> ParseString() -> CreateRPN() -> ParseCmdCode()
        //        -> ParseCmdCodeBulk(): the crash region.
        parser.Eval();

        // Exercise bulk mode too, which routes through ParseCmdCodeBulk
        // with non-zero nOffset values.
        const int kBulk = 8;
        std::vector<mu::value_type> va(kBulk, 1.0), vb(kBulk, 2.0), vc(kBulk, 3.0);
        std::vector<mu::value_type> results(kBulk, 0.0);

        mu::Parser bulkParser;
        bulkParser.DefineStrFunc(_T("s1"), StrFun1);
        bulkParser.DefineStrFunc(_T("s2"), StrFun2);
        bulkParser.DefineStrFunc(_T("s3"), StrFun3);
        bulkParser.DefineFun(_T("f0"), Fun0);
        bulkParser.DefineFun(_T("f1"), Fun1);
        bulkParser.DefineFun(_T("f2"), Fun2);
        bulkParser.DefineVar(_T("a"), va.data());
        bulkParser.DefineVar(_T("b"), vb.data());
        bulkParser.DefineVar(_T("c"), vc.data());
        bulkParser.SetExpr(expr);
        bulkParser.Eval(results.data(), kBulk);

    } catch (mu::Parser::exception_type& e) {
        // Parse/eval errors are expected for most inputs; ignore.
    } catch (...) {
        // Swallow other library-thrown exceptions so only sanitizer
        // findings surface as crashes.
    }

    return 0;
}