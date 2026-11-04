#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>
#include <cmath>

#include "muParser.h"

// Root cause: ParseCmdCodeBulk indexes a Stack buffer sized by CreateRPN's
// resize of m_vStackBuffer, using the RPN's declared max-stack-size. When the
// RPN byte code's stack-depth bookkeeping disagrees with the actual run-time
// stack usage, sidx walks off the buffer (the recorded heap-buffer-overflow).
//
// This harness keeps the PoC's bytes->SetExpr mapping (so the seed is valid)
// but, instead of only driving Eval() (which reproduces the known crash),
// it exercises the SAME compiled RPN through the bulk-evaluation entry point
// (Eval over an array == ParseCmdCodeBulk with nOffset!=0), and it adds a
// metamorphic oracle no sanitizer performs:
//
//   For a correct implementation, bulk evaluation with N identical rows must
//   yield, for every row, the SAME value as the scalar Eval() on the same
//   expression+variable bindings. If the per-row result diverges (and neither
//   path threw), the RPN/stack bookkeeping produced inconsistent output ->
//   evidence that the fix merely papered over the symptom.
//
// This drives ParseCmdCodeBulk along nOffset!=0 / nThreadID==0 paths that the
// scalar-only reference harness never reaches.

static bool nearly_equal(double a, double b) {
  if (std::isnan(a) && std::isnan(b)) return true;
  if (std::isinf(a) || std::isinf(b)) return a == b;
  double diff = std::fabs(a - b);
  double scale = std::fmax(std::fabs(a), std::fabs(b));
  return diff <= 1e-9 * std::fmax(1.0, scale);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size == 0) return 0;

  // Keep the reference mapping: the whole input is the expression string.
  std::string expr((const char *)data, size);

  // Carve a couple of variable seed bytes from the tail so the parser has
  // real variables to bind (and so cmVAR tokens get exercised in bulk mode).
  // We do NOT alter the expression bytes themselves.
  const int kBulk = 7;

  // ---- Path A: scalar evaluation (anchor path, reaches ParseCmdCode) ----
  double scalarResult = 0.0;
  bool scalarOk = false;
  {
    mu::Parser parser;
    // Provide a handful of named variables the expression may reference.
    static double va = 1.0, vb = 2.0, vc = 3.0, vd = 4.0;
    va = 1.0; vb = 2.0; vc = 3.0; vd = 4.0;
    try {
      parser.DefineVar("a", &va);
      parser.DefineVar("b", &vb);
      parser.DefineVar("c", &vc);
      parser.DefineVar("d", &vd);
      parser.SetExpr(expr);
      scalarResult = parser.Eval();
      scalarOk = true;
    } catch (mu::Parser::exception_type &) {
      scalarOk = false;
    } catch (...) {
      scalarOk = false;
    }
  }

  // ---- Path B: bulk evaluation of the SAME expression (reaches
  //              ParseCmdCodeBulk with nOffset != 0) ----
  std::vector<double> bulkResults;
  bool bulkOk = false;
  {
    mu::Parser parser;
    // Bulk-mode variables must be arrays of length == number of rows.
    static std::vector<double> ba, bb, bc, bd;
    ba.assign(kBulk, 1.0);
    bb.assign(kBulk, 2.0);
    bc.assign(kBulk, 3.0);
    bd.assign(kBulk, 4.0);
    bulkResults.assign(kBulk, 0.0);
    try {
      parser.DefineVar("a", ba.data());
      parser.DefineVar("b", bb.data());
      parser.DefineVar("c", bc.data());
      parser.DefineVar("d", bd.data());
      parser.SetExpr(expr);
      // Eval(results, nBulkSize) drives ParseCmdCodeBulk per row.
      parser.Eval(bulkResults.data(), kBulk);
      bulkOk = true;
    } catch (mu::Parser::exception_type &) {
      bulkOk = false;
    } catch (...) {
      bulkOk = false;
    }
  }

  // ---- Metamorphic oracle ----
  // Same expression, same (constant) variable bindings across all rows:
  //  (1) every bulk row must agree with every other bulk row;
  //  (2) when the scalar path also succeeded, each row must match the scalar
  //      result. A disagreement means the RPN stack bookkeeping produced a
  //      row-dependent or path-dependent value for an input with no per-row
  //      variation -- a correctness violation no sanitizer detects.
  if (bulkOk) {
    // (1) inter-row consistency
    for (int i = 1; i < kBulk; ++i) {
      if (!nearly_equal(bulkResults[0], bulkResults[i])) {
        fprintf(stderr,
                "[oracle:bulk-row-divergence] row0=%.17g row%d=%.17g for "
                "constant bindings\n",
                bulkResults[0], i, bulkResults[i]);
        std::abort();
      }
    }
    // (2) scalar vs bulk consistency
    if (scalarOk) {
      if (!nearly_equal(scalarResult, bulkResults[0])) {
        fprintf(stderr,
                "[oracle:scalar-vs-bulk] scalar=%.17g bulk=%.17g for same "
                "expression and bindings\n",
                scalarResult, bulkResults[0]);
        std::abort();
      }
    }
  }

  return 0;
}