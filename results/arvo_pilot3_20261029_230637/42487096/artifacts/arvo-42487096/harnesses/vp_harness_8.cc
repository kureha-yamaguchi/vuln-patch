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
// The ORIGINAL crash is a heap-buffer-overflow inside ParseCmdCodeBulk,
// reached through ParseString -> ParseCmdCode. The root cause is that the
// RPN stack buffer (m_vStackBuffer, sized in CreateRPN from the computed max
// stack size) is undersized relative to the actual stack index movement the
// bytecode performs at evaluation time: GetMaxStackSize()/the resize in
// CreateRPN disagrees with what ParseCmdCode[Bulk] actually indexes.
//
// Instead of re-walking the same ParseString/Eval() path (which just
// re-finds the known crash on the seed PoC), this harness routes the SAME
// parsed state through the BULK evaluation entry point (Eval over an array /
// ParseCmdCodeBulk with a non-zero nOffset) AND adds a metamorphic oracle:
//
//   For any expression that contains no bulk-only variables, evaluating it
//   in bulk mode with N identical variable rows must produce N identical
//   results, each equal to the scalar Eval() of the same expression.
//
// A correct implementation must satisfy that. If bulk evaluation disagrees
// with scalar evaluation (because the stack buffer is mis-sized and the
// bulk index arithmetic reads/writes a different cell), the oracle fires
// where no sanitizer would -- catching a fix that merely stops the overflow
// from landing in unmapped memory without fixing the sizing logic.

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
  // Keep the reference harness's bytes->expression mapping intact so the
  // recorded PoC remains a valid seed.
  std::string expr((const char *)data, size);

  // --- Path A: scalar evaluation (anchor; may reach the known region) ---
  double scalarResult = 0.0;
  bool scalarOk = false;
  {
    try {
      mu::Parser parser;
      // Provide a couple of named variables the expression may reference so
      // that CreateRPN emits cmVAR tokens and the bulk/scalar paths exercise
      // variable access (cmVAR + nOffset) -- the exact code that indexes the
      // stack buffer in ParseCmdCodeBulk.
      static double va = 1.5, vb = 2.25;
      parser.DefineVar("a", &va);
      parser.DefineVar("b", &vb);
      parser.SetExpr(expr);
      scalarResult = parser.Eval();
      scalarOk = true;
    } catch (mu::Parser::exception_type &) {
      scalarOk = false;
    } catch (...) {
      scalarOk = false;
    }
  }

  // --- Path B: bulk evaluation of the SAME expression ---
  // Drive ParseCmdCodeBulk via the public bulk Eval(results, nBulkSize).
  // This reaches ParseCmdCodeBulk along a DIFFERENT stack than the known
  // ParseString/ParseCmdCode path: here nOffset is non-zero for rows > 0.
  const int kRows = 8;
  std::vector<double> results(kRows, 0.0);
  std::vector<double> bulkA(kRows, 1.5);
  std::vector<double> bulkB(kRows, 2.25);
  bool bulkOk = false;
  {
    try {
      mu::Parser parser;
      parser.DefineVar("a", &bulkA[0]);
      parser.DefineVar("b", &bulkB[0]);
      parser.SetExpr(expr);
      parser.Eval(&results[0], kRows);
      bulkOk = true;
    } catch (mu::Parser::exception_type &) {
      bulkOk = false;
    } catch (...) {
      bulkOk = false;
    }
  }

  // --- Metamorphic oracle ---
  // Only compare when both modes accepted the expression. Bulk rows all use
  // identical variable values, so every row must equal every other row, and
  // (when scalar succeeded with the same variable values) must equal the
  // scalar result.
  if (bulkOk) {
    for (int i = 1; i < kRows; ++i) {
      if (!finite_eq(results[0], results[i])) {
        fprintf(stderr,
                "[oracle:bulk-row-divergence] bulk row %d = %.17g differs "
                "from row 0 = %.17g for identical variable inputs\n",
                i, results[i], results[0]);
        std::abort();
      }
    }
    if (scalarOk) {
      if (!finite_eq(scalarResult, results[0])) {
        fprintf(stderr,
                "[oracle:bulk-vs-scalar] bulk result %.17g disagrees with "
                "scalar result %.17g for the same expression and inputs\n",
                results[0], scalarResult);
        std::abort();
      }
    }
  }

  return 0;
}