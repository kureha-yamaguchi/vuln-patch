#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <cmath>

#include "muParser.h"

// Sibling-bug harness for muParser ParseCmdCodeBulk / ParseString region.
//
// Root cause: CreateRPN() sizes m_vStackBuffer from the token stack depth, but
// ParseCmdCode / ParseCmdCodeBulk index Stack[] with a running `sidx` whose
// bounds are driven by the emitted bytecode. When the RPN byte stream and the
// allocated stack buffer disagree, the parse engine walks off the buffer.
//
// The already-found crash is the heap-buffer-overflow in the *default* Eval()
// path via ParseCmdCode. Here we diverge:
//
//  1) We drive the SAME parsed state into the BULK evaluation path
//     (Eval(results, nBulkSize)) which calls ParseCmdCodeBulk directly with a
//     non-zero nOffset / nThreadID -- an index arithmetic path the generic
//     Eval() never exercises (the `nThreadID * (size/MaxThreads)` base-pointer
//     computation). This is a different entry path into the touched code.
//
//  2) We add a metamorphic oracle with NO sanitizer equivalent: for a given
//     expression, scalar Eval() and bulk Eval() on a variable held constant
//     across all bulk slots MUST agree numerically. A fix that merely resizes
//     the stack buffer but mis-computes the per-thread base offset would pass
//     ASan yet silently return wrong results -- that disagreement is reported
//     as [oracle:bulk_vs_scalar] and aborts.

static const int kBulk = 8;

// Variables referenced by the parser. Bulk mode reads Val.ptr[nOffset], so the
// backing array must be at least kBulk wide per variable.
static double g_x[kBulk];
static double g_y[kBulk];
static double g_z[kBulk];

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0) return 0;

    // Keep the reference harness's bytes->expression mapping intact so the
    // recorded PoC remains a valid seed: the whole buffer is the expression.
    std::string expr((const char *)data, size);

    // ---- Scalar evaluation (anchor: ParseCmdCode / ParseString path) ----
    double scalar = 0.0;
    bool scalar_ok = false;
    {
        mu::Parser parser;
        double vx = 1.0, vy = 2.0, vz = 3.0;
        try {
            parser.DefineVar("x", &vx);
            parser.DefineVar("y", &vy);
            parser.DefineVar("z", &vz);
            parser.SetExpr(expr);
            scalar = parser.Eval();
            scalar_ok = true;
        } catch (mu::Parser::exception_type &) {
            scalar_ok = false;
        } catch (...) {
            scalar_ok = false;
        }
    }

    // ---- Bulk evaluation (DIFFERENT entry path: ParseCmdCodeBulk) ----
    double bulk_first = 0.0;
    bool bulk_ok = false;
    bool bulk_internally_consistent = true;
    {
        mu::Parser parser;
        // All bulk slots carry identical values -> each slot must equal scalar.
        for (int i = 0; i < kBulk; ++i) {
            g_x[i] = 1.0;
            g_y[i] = 2.0;
            g_z[i] = 3.0;
        }
        double results[kBulk];
        for (int i = 0; i < kBulk; ++i) results[i] = 0.0;

        try {
            parser.DefineVar("x", &g_x[0]);
            parser.DefineVar("y", &g_y[0]);
            parser.DefineVar("z", &g_z[0]);
            parser.SetExpr(expr);
            // Drives ParseCmdCodeBulk with nOffset = 0..kBulk-1.
            parser.Eval(results, kBulk);
            bulk_ok = true;
            bulk_first = results[0];

            // Internal consistency: identical inputs -> identical outputs
            // across every bulk slot. A base-offset miscomputation in
            // ParseCmdCodeBulk corrupts only some slots.
            for (int i = 1; i < kBulk; ++i) {
                double a = results[i];
                double b = results[0];
                if (std::isnan(a) && std::isnan(b)) continue;
                if (a != b) {
                    bulk_internally_consistent = false;
                    break;
                }
            }
        } catch (mu::Parser::exception_type &) {
            bulk_ok = false;
        } catch (...) {
            bulk_ok = false;
        }
    }

    // ---- Oracle 1: all bulk slots with identical inputs must be identical ----
    if (bulk_ok && !bulk_internally_consistent) {
        fprintf(stderr,
                "[oracle:bulk_slot_divergence] identical bulk inputs produced "
                "differing outputs in ParseCmdCodeBulk\n");
        std::abort();
    }

    // ---- Oracle 2: bulk result must equal scalar result ----
    if (scalar_ok && bulk_ok) {
        double a = scalar;
        double b = bulk_first;
        bool disagree;
        if (std::isnan(a) && std::isnan(b)) {
            disagree = false;
        } else if (std::isinf(a) || std::isinf(b)) {
            disagree = (a != b);
        } else {
            double diff = std::fabs(a - b);
            double scale = std::fabs(a) + std::fabs(b) + 1.0;
            disagree = (diff > 1e-9 * scale);
        }
        if (disagree) {
            fprintf(stderr,
                    "[oracle:bulk_vs_scalar] scalar Eval()=%.17g but bulk "
                    "Eval()[0]=%.17g for same expression/variables\n",
                    a, b);
            std::abort();
        }
    }

    return 0;
}