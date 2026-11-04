#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

#include "muParser.h"

// A couple of trivial string functions so expressions like ("...") style
// / string-argument functions can exist in the grammar the PoC exercised.
static mu::value_type StrFun1(const char* a) { return (mu::value_type)strlen(a); }
static mu::value_type StrFun2(const char* a, const char* b) {
    return (mu::value_type)(strlen(a) + strlen(b));
}
static mu::value_type StrFun3(const char* a, const char* b, const char* c) {
    return (mu::value_type)(strlen(a) + strlen(b) + strlen(c));
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    // Carve a bulk size from the first byte. muParser bulk mode uses the
    // provided nBulkSize to index per-thread stack buffers; a mismatch between
    // the declared bulk size and the actually-allocated stack buffer is the
    // kind of thing the ParseCmdCodeBulk indexing math (nThreadID * (size/Max))
    // can get wrong -> this is the region we want to probe.
    int nBulk = 1 + (data[0] % 64);

    const uint8_t *payload = data + 1;
    size_t payload_size = size - 1;

    std::string expr(reinterpret_cast<const char *>(payload), payload_size);

    // Bulk-mode variable storage: one value per bulk element.
    std::vector<mu::value_type> a(nBulk);
    std::vector<mu::value_type> b(nBulk);
    std::vector<mu::value_type> c(nBulk);
    for (int i = 0; i < nBulk; ++i) {
        a[i] = (mu::value_type)(i + 1);
        b[i] = (mu::value_type)((i % 7) - 3);
        c[i] = (mu::value_type)(0.5 * i);
    }

    std::vector<mu::value_type> results(nBulk, 0.0);

    try {
        mu::Parser parser;

        // Bind variables so that cmVAR tokens are produced -> these use
        // *(pTok->Val.ptr + nOffset) inside ParseCmdCodeBulk, driving the
        // offset arithmetic that the original overflow came from.
        parser.DefineVar("a", &a[0]);
        parser.DefineVar("b", &b[0]);
        parser.DefineVar("c", &c[0]);

        // Some constants so cmVAL / cmVARMUL / cmVARPOW paths are reachable.
        parser.DefineConst("k", 3.0);

        // String functions so expressions containing "..." literals parse,
        // matching the PoC shape (("),(" "),...).
        parser.DefineStrFunc("s1", StrFun1);
        parser.DefineStrFunc("s2", StrFun2);
        parser.DefineStrFunc("s3", StrFun3);

        parser.SetExpr(expr);

        // Drive the bulk evaluation path: this calls ParseCmdCodeBulk per
        // element, which is the under-fuzzed region the fix touched.
        parser.Eval(&results[0], nBulk);
    } catch (mu::Parser::exception_type & /*e*/) {
        // Expected for malformed expressions; ignore.
    } catch (...) {
        // Ignore other library-signalled errors.
    }

    return 0;
}