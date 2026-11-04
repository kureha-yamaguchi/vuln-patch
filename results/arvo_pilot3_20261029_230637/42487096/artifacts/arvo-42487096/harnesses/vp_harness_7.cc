#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>
#include <cmath>

#include "muParser.h"

// Sibling-bug harness for the muParser ParseCmdCodeBulk heap-buffer-overflow.
//
// Root cause: CreateRPN() sizes m_vStackBuffer from the RPN's computed max
// stack depth, but ParseCmdCodeBulk() indexes Stack[] using a running sidx
// that, for certain token streams, walks outside the allocated buffer. The
// original PoC reached this through the plain scalar Eval() path.
//
// To add NEW evidence we drive the SAME input shape through the BULK
// evaluation entry point (Eval(results, nBulkSize)) instead of scalar Eval().
// That path calls ParseCmdCodeBulk() directly with nOffset != 0 and a stack
// buffer partitioned across threads/offsets -- a DIFFERENT call sequence into
// the touched region than the one the set already walked.
//
// We also bind a real variable so cmVAR/cmVARMUL/cmVARPOW tokens (which the
// scalar-only PoC path may not exercise with offsets) get produced and
// indexed with nOffset applied inside ParseCmdCodeBulk.
//
// Additionally we add a metamorphic oracle: for a well-formed expression,
// evaluating the same formula in bulk mode must produce, for every row,
// exactly the scalar result (since all variable-array entries are identical).
// Any disagreement that is not a NaN/Inf artefact is reported as [oracle:bulk].

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0) return 0;

    // Keep the reference mapping: the fuzzed bytes ARE the expression string.
    std::string expr((const char *)data, size);

    // Bulk size derived from input so mutation can vary partitioning, but
    // bounded to keep allocations sane.
    const int nBulk = 8;

    // Backing arrays for a bound variable. In bulk mode each variable is an
    // array of nBulk entries; ParseCmdCodeBulk reads *(ptr + nOffset).
    std::vector<double> varA(nBulk, 0.0);
    std::vector<double> varB(nBulk, 0.0);
    // Fill with identical values per row so bulk == scalar for a correct impl.
    for (int i = 0; i < nBulk; ++i) {
        varA[i] = 1.5;
        varB[i] = 2.0;
    }

    // --- Path 1: bulk evaluation (distinct entry into ParseCmdCodeBulk) ---
    double bulkResults[nBulk];
    bool bulkOk = false;
    double bulkFirst = 0.0;
    try {
        mu::Parser parser;
        parser.DefineVar("a", &varA[0]);
        parser.DefineVar("b", &varB[0]);
        parser.SetExpr(expr);
        for (int i = 0; i < nBulk; ++i) bulkResults[i] = 0.0;
        parser.Eval(bulkResults, nBulk);
        bulkOk = true;
        bulkFirst = bulkResults[0];

        // Metamorphic: all rows identical inputs => identical outputs.
        for (int i = 1; i < nBulk; ++i) {
            double a = bulkResults[0];
            double c = bulkResults[i];
            bool aNan = std::isnan(a), cNan = std::isnan(c);
            if (aNan && cNan) continue;
            if (aNan != cNan) {
                fprintf(stderr,
                        "[oracle:bulk] row %d NaN-disagrees with row 0 "
                        "(%g vs %g)\n", i, c, a);
                std::abort();
            }
            if (std::isinf(a) || std::isinf(c)) continue;
            double diff = std::fabs(a - c);
            double scale = std::fabs(a) + std::fabs(c) + 1.0;
            if (diff > 1e-9 * scale) {
                fprintf(stderr,
                        "[oracle:bulk] bulk rows diverge for identical "
                        "inputs: row0=%g row%d=%g\n", a, i, c);
                std::abort();
            }
        }
    } catch (mu::Parser::exception_type &) {
        // rejected expression; nothing to compare.
    } catch (...) {
        // swallow non-parser exceptions to avoid false positives.
    }

    // --- Path 2: scalar evaluation of the same formula, same variables ---
    // Cross-check bulk vs scalar for correctness, exercising ParseCmdCode too.
    if (bulkOk) {
        try {
            mu::Parser parser;
            parser.DefineVar("a", &varA[0]);
            parser.DefineVar("b", &varB[0]);
            parser.SetExpr(expr);
            double scalar = parser.Eval();

            bool bNan = std::isnan(bulkFirst), sNan = std::isnan(scalar);
            if (!(bNan && sNan) &&
                !std::isinf(bulkFirst) && !std::isinf(scalar)) {
                if (bNan != sNan) {
                    fprintf(stderr,
                            "[oracle:bulk] scalar/bulk NaN mismatch "
                            "(scalar=%g bulk=%g)\n", scalar, bulkFirst);
                    std::abort();
                }
                double diff = std::fabs(bulkFirst - scalar);
                double scale = std::fabs(bulkFirst) + std::fabs(scalar) + 1.0;
                if (diff > 1e-9 * scale) {
                    fprintf(stderr,
                            "[oracle:bulk] scalar=%g != bulk[0]=%g for same "
                            "formula\n", scalar, bulkFirst);
                    std::abort();
                }
            }
        } catch (mu::Parser::exception_type &) {
            // scalar rejected but bulk accepted: that itself is suspicious,
            // but parser state differences can be legitimate; don't abort.
        } catch (...) {
        }
    }

    return 0;
}