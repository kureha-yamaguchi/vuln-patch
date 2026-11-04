// Sibling-bug harness for muParser ParseCmdCodeBulk region.
//
// Root cause (from the crash report): CreateRPN() sizes m_vStackBuffer from the
// bytecode's max stack size, but ParseCmdCodeBulk / ParseCmdCode walks the RPN
// driving `sidx` with *per-token* stack deltas. For certain expressions the
// running stack index exceeds the pre-sized buffer, producing a heap OOB.
//
// The already-walked path reaches ParseCmdCodeBulk via the SHORT/normal Eval()
// after a naked SetExpr/Eval. To add evidence we:
//   (1) Route the SAME input shape through BULK mode (parser.Eval(results,n)),
//       which calls ParseCmdCodeBulk with nOffset!=0 and nThreadID!=0 — a
//       *different* stack base computation and a different call stack to the
//       same faulting frame.
//   (2) Add a metamorphic ORACLE: for a successfully-parsed scalar expression,
//       scalar Eval() and bulk Eval() (all variables set identically across
//       all rows) MUST produce the same value in every row. Any correct
//       implementation guarantees this. A fix that merely re-sizes the buffer
//       but corrupts bulk indexing would be caught here where no sanitizer
//       fires.

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <cmath>
#include <vector>

#include "muParser.h"

// A few bound variables so the parser can build cmVAR / cmASSIGN tokens, which
// are the token kinds whose per-token sidx deltas drive the overflow.
static double g_a, g_b, g_c;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Keep the reference harness's exact bytes->expression mapping so the
  // recorded PoC remains a valid seed.
  std::string expr((const char *)data, size);

  // Use a byte beyond the expression-ish region (if any) to pick a modest
  // bulk row count; default to a small value. This does NOT re-encode the
  // expression: the full (data,size) still becomes the expression string.
  int nBulk = 4;
  if (size > 0) {
    nBulk = 1 + (data[size - 1] & 0x7); // 1..8 rows
  }

  // ---- Path A: bulk evaluation (different entry into ParseCmdCodeBulk) ----
  {
    try {
      mu::Parser parser;
      g_a = 0.5; g_b = 1.5; g_c = 2.5;
      parser.DefineVar("a", &g_a);
      parser.DefineVar("b", &g_b);
      parser.DefineVar("c", &g_c);
      parser.SetExpr(expr);

      std::vector<double> results(nBulk, 0.0);
      // Bulk Eval: drives ParseCmdCodeBulk with nOffset!=0 / nThreadID!=0.
      parser.Eval(results.data(), nBulk);
    } catch (mu::Parser::exception_type &) {
      // parse/eval error — not interesting.
    } catch (...) {
    }
  }

  // ---- Path B: scalar vs bulk consistency oracle ----
  {
    bool scalar_ok = false;
    double scalar_val = 0.0;
    try {
      mu::Parser parser;
      g_a = 0.5; g_b = 1.5; g_c = 2.5;
      parser.DefineVar("a", &g_a);
      parser.DefineVar("b", &g_b);
      parser.DefineVar("c", &g_c);
      parser.SetExpr(expr);
      scalar_val = parser.Eval();
      scalar_ok = true;
    } catch (mu::Parser::exception_type &) {
      scalar_ok = false;
    } catch (...) {
      scalar_ok = false;
    }

    if (scalar_ok && std::isfinite(scalar_val)) {
      bool bulk_ok = false;
      std::vector<double> results(nBulk, 0.0);
      try {
        mu::Parser parser;
        // Identical variable values across all bulk rows.
        g_a = 0.5; g_b = 1.5; g_c = 2.5;
        parser.DefineVar("a", &g_a);
        parser.DefineVar("b", &g_b);
        parser.DefineVar("c", &g_c);
        parser.SetExpr(expr);
        parser.Eval(results.data(), nBulk);
        bulk_ok = true;
      } catch (mu::Parser::exception_type &) {
        bulk_ok = false;
      } catch (...) {
        bulk_ok = false;
      }

      if (bulk_ok) {
        for (int i = 0; i < nBulk; ++i) {
          double bv = results[i];
          if (!std::isfinite(bv) && !std::isfinite(scalar_val))
            continue; // both non-finite: acceptable
          // Compare with a tolerance for floating rounding differences.
          double diff = std::fabs(bv - scalar_val);
          double scale = std::fabs(scalar_val);
          double tol = 1e-9 * (scale > 1.0 ? scale : 1.0);
          if (diff > tol) {
            fprintf(stderr,
                    "[oracle:bulk_scalar_mismatch] row %d: bulk=%.17g "
                    "scalar=%.17g (expr=%zu bytes)\n",
                    i, bv, scalar_val, expr.size());
            std::abort();
          }
        }
      }
    }
  }

  return 0;
}