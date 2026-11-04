#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>
#include <cmath>

#include "muParser.h"

// Sibling-bug harness for muParser ParseCmdCodeBulk heap-buffer-overflow.
//
// Root cause: CreateRPN() sizes m_vStackBuffer from the byte-code max stack
// size, but ParseCmdCodeBulk indexes into Stack using a running sidx that
// can walk past the allocated region when the RPN that CreateRPN produced
// disagrees with the stack depth the evaluator actually needs. The crash
// frame is reached via Eval() -> ParseString -> ParseCmdCode -> ParseCmdCodeBulk.
//
// The already-covered path drives Eval() (single value), which routes through
// ParseCmdCode / ParseCmdCodeBulk(0,0). To add evidence we drive the SAME
// parsed expression through the BULK evaluation entry point, Eval(results, n),
// which calls ParseCmdCodeBulk(nOffset, nThreadID) with NON-zero offsets --
// a path the reference harness never exercises and the fix may not have
// hardened. We also register bound variables so cmVAR / cmVARMUL / cmASSIGN
// token paths inside ParseCmdCodeBulk get real pointers to index with nOffset.
//
// Oracle: for a formula with no variables, every element of a bulk evaluation
// must equal the scalar Eval() of the same formula. If the bulk path produces
// a different number for lane i than the scalar path (same input, same RPN),
// that is a correctness divergence no sanitizer catches.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    // Keep the reference harness's bytes->expression mapping intact so the
    // recorded PoC remains a valid seed: the whole input is the expression.
    std::string expr((const char *)data, size);

    // Bulk size: a few lanes so nOffset varies inside ParseCmdCodeBulk.
    // Keep it modest so the backing buffers stay small and allocation is cheap.
    const int kBulk = 8;

    // Backing storage for bound variables used in bulk mode. muParser's bulk
    // Eval indexes variables as *(ptr + nOffset), so each must have kBulk slots.
    std::vector<double> a_vals(kBulk, 1.5);
    std::vector<double> b_vals(kBulk, 2.5);

    try {
        mu::Parser parser;

        // Bind variables so expressions referencing them produce cmVAR /
        // cmVARMUL / cmASSIGN bytecode, driving those branches in
        // ParseCmdCodeBulk with a non-zero nOffset.
        parser.DefineVar("a", &a_vals[0]);
        parser.DefineVar("b", &b_vals[0]);

        parser.SetExpr(expr);

        // ---- Path 1: bulk evaluation (the under-fuzzed entry point) ----
        std::vector<double> results(kBulk, 0.0);
        parser.Eval(&results[0], kBulk);

        // ---- Path 2: scalar evaluation of the SAME parsed expression ----
        // Determine whether the expression uses any bound variable; only then
        // can bulk lanes legitimately differ (variables carry per-lane data).
        bool uses_var = (expr.find('a') != std::string::npos) ||
                        (expr.find('b') != std::string::npos);

        int nNum = 0;
        const mu::varmap_type &usedVars = parser.GetUsedVar();
        nNum = (int)usedVars.size();

        double scalar = parser.Eval();

        // Metamorphic oracle: if the formula does not actually use any
        // variable, all bulk lanes must equal the scalar result, because the
        // RPN is identical and nOffset only matters for variable loads.
        if (!uses_var && nNum == 0) {
            for (int i = 0; i < kBulk; ++i) {
                double lane = results[i];
                bool both_nan = std::isnan(lane) && std::isnan(scalar);
                if (both_nan)
                    continue;
                // Allow exact equality (deterministic bytecode interpreter).
                double diff = lane - scalar;
                if (diff != 0.0) {
                    // Tolerate pure floating rounding equivalence? No: the same
                    // bytecode on constant data should be bit-identical.
                    fprintf(stderr,
                            "[oracle:bulk-vs-scalar] lane %d = %.17g but scalar = %.17g "
                            "for constant expression\n",
                            i, lane, scalar);
                    std::abort();
                }
            }
        }
    } catch (mu::Parser::exception_type &e) {
        // Parse/eval errors are expected for arbitrary fuzz input; ignore.
    } catch (...) {
        // Any non-muParser exception is also tolerated (not our concern here).
    }

    return 0;
}