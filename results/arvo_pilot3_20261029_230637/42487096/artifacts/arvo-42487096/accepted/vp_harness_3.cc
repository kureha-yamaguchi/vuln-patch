#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>
#include <cmath>

#include "muParser.h"

// Sibling-bug harness.
//
// The ORIGINAL crash walks: SetExpr(expr); Eval();  -> ParseString -> CreateRPN
// -> ParseCmdCode -> ParseCmdCodeBulk, where the stack buffer was sized by
// CreateRPN()'s resize() and then indexed with a `sidx` that the token stream
// can drive out of bounds.
//
// The root cause is: the stack-size computed at CreateRPN time
// (GetMaxStackSize via Finalize) does not match the actual index excursions
// the bytecode interpreter performs at evaluation time. The crashing path was
// the *generic* ParseCmdCode / ParseCmdCodeBulk route.
//
// To add NEW evidence we deliberately diverge:
//   (1) We route the SAME input shape through the BULK evaluation entry point
//       (Eval(result[], nBulkSize)), which calls ParseCmdCodeBulk with a
//       nonzero nOffset / threaded stack slicing — a different path into the
//       crash frame (the `nThreadID * (size/s_MaxNumOpenMPThreads)` base
//       pointer arithmetic is only exercised in bulk mode).
//   (2) We add a metamorphic oracle with no sanitizer equivalent:
//       for a successfully-parsed scalar expression, single Eval() and the
//       first element of a bulk Eval() over variables that are constant across
//       the bulk MUST agree. A fix that merely resizes the scalar stack but
//       leaves the bulk path (or vice versa) inconsistent is caught here even
//       when neither variant crashes.
//
// We keep the reference harness's bytes->expression mapping intact so the
// recorded PoC remains a valid seed.

static bool finite_eq(double a, double b) {
    if (std::isnan(a) && std::isnan(b)) return true;
    if (std::isinf(a) && std::isinf(b)) return (a > 0) == (b > 0);
    if (std::isnan(a) || std::isnan(b)) return false;
    if (std::isinf(a) || std::isinf(b)) return false;
    double diff = std::fabs(a - b);
    double scale = std::fabs(a) + std::fabs(b) + 1.0;
    return diff <= 1e-9 * scale;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0) return 0;

    // Same bytes->string mapping as the reference harness (no re-encoding).
    std::string expr(reinterpret_cast<const char *>(data), size);

    // -------- Path A: bulk evaluation of the raw expression --------
    // This drives CreateRPN then ParseCmdCodeBulk with nOffset != 0 across the
    // bulk slots, a route the original (scalar Eval) harness never takes.
    {
        const int kBulk = 7;
        try {
            mu::Parser parser;

            // Provide a couple of bulk variables so the token reader can bind
            // identifiers and AddVar / cmVAR paths get exercised with offsets.
            static double a[kBulk];
            static double b[kBulk];
            for (int i = 0; i < kBulk; ++i) { a[i] = (double)(i + 1); b[i] = 0.5 * i; }
            parser.DefineVar("a", a);
            parser.DefineVar("b", b);

            parser.SetExpr(expr);

            std::vector<double> results(kBulk, 0.0);
            // Eval(results, nBulkSize) -> ParseCmdCodeBulk(nOffset, 0)
            parser.Eval(results.data(), kBulk);
        } catch (mu::Parser::exception_type &) {
            // parse/eval rejected -> not a bug
        } catch (...) {
        }
    }

    // -------- Path B: scalar vs bulk metamorphic oracle --------
    // If both single and bulk evaluation succeed AND the bulk variables are
    // constant across slots, every bulk slot must equal the scalar result.
    {
        const int kBulk = 4;
        bool okScalar = false, okBulk = false;
        double scalarVal = 0.0;
        std::vector<double> bulkVals(kBulk, 0.0);

        // constant-across-slots bulk variables
        static double cx[kBulk];
        static double cy[kBulk];
        for (int i = 0; i < kBulk; ++i) { cx[i] = 3.0; cy[i] = -2.0; }

        try {
            mu::Parser parser;
            double sx = 3.0, sy = -2.0;
            parser.DefineVar("x", &sx);
            parser.DefineVar("y", &sy);
            parser.SetExpr(expr);
            scalarVal = parser.Eval();
            okScalar = true;
        } catch (...) {
            okScalar = false;
        }

        try {
            mu::Parser parser;
            parser.DefineVar("x", cx);
            parser.DefineVar("y", cy);
            parser.SetExpr(expr);
            parser.Eval(bulkVals.data(), kBulk);
            okBulk = true;
        } catch (...) {
            okBulk = false;
        }

        if (okScalar && okBulk) {
            for (int i = 0; i < kBulk; ++i) {
                if (!finite_eq(scalarVal, bulkVals[i])) {
                    fprintf(stderr,
                            "[oracle:scalar_vs_bulk] scalar=%.17g bulk[%d]=%.17g "
                            "disagree for identical constant inputs\n",
                            scalarVal, i, bulkVals[i]);
                    std::abort();
                }
            }
        }
    }

    // -------- Path C: re-entrant reuse of a single parser --------
    // Re-using the same parser instance across SetExpr/Eval cycles exercises
    // CreateRPN()'s re-resize of the shared stack buffer; a stale size here is
    // another way to drive ParseCmdCode[Bulk] past the buffer.
    {
        try {
            mu::Parser parser;
            static double v[1] = {1.25};
            parser.DefineVar("a", v);
            parser.SetExpr("a+a");   // small, well-formed
            parser.Eval();
            parser.SetExpr(expr);    // then the fuzzed (possibly large) expr
            parser.Eval();
            parser.SetExpr("a*a");   // then small again, reusing the buffer
            parser.Eval();
        } catch (mu::Parser::exception_type &) {
        } catch (...) {
        }
    }

    return 0;
}