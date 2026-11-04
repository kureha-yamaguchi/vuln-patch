// Sibling-bug harness for muParser ParseCmdCodeBulk / ParseString region.
//
// Root cause (from crash report): CreateRPN() resizes m_vStackBuffer to a size
// derived from GetMaxStackSize(), but the actual stack index movement during
// ParseCmdCode / ParseCmdCodeBulk can exceed that bound, so indexing
// Stack[sidx]/Stack[sidx+1] reads/writes out of the heap allocation.
//
// The already-found crash is the ASAN heap-buffer-overflow in ParseCmdCodeBulk
// reached through Eval() -> ParseString() -> ParseCmdCode().
//
// This harness keeps the SAME bytes-to-API mapping (string from (data,size),
// SetExpr, then evaluate) so the recorded PoC remains a valid seed, but wins a
// DIFFERENT way:
//
//   * It drives the parsed state through the BULK evaluation entry point
//     (Eval(results, nBulkSize)) which routes directly into
//     ParseCmdCodeBulk(nOffset, nThreadID) with non-zero offsets — a call the
//     reference harness never makes, exercising the `*(pTok->Val.ptr+nOffset)`
//     and assign paths at offsets > 0.
//
//   * It adds a model-free ORACLE (no sanitizer performs this): for a correct
//     RPN machine, evaluating the same expression in scalar mode and as every
//     lane of a bulk evaluation must agree numerically (all variable values
//     are identical across lanes here). Any disagreement between scalar Eval()
//     and a bulk lane means the stack-indexing / offset arithmetic produced a
//     wrong result — exactly the class of defect the reported overflow is a
//     symptom of, caught even when it does not stray far enough to trip ASAN.

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <cmath>
#include <string>
#include <vector>

#include "muParser.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Keep the reference harness's mapping: the whole input is the expression.
  std::string expr((const char *)data, size);

  // Bound work: very long expressions only slow the fuzzer without adding
  // coverage of the targeted region.
  if (expr.size() > 4096)
    return 0;

  // --- Path 1: scalar evaluation (anchors the PoC, same as reference) ------
  double scalar = 0.0;
  bool scalar_ok = false;
  {
    try {
      mu::Parser parser;
      // Provide a couple of bound variables so expressions that reference
      // variables compile and reach the cmVAR / cmVARMUL / cmASSIGN opcodes
      // that index the stack buffer and apply nOffset.
      static thread_local double va = 1.5, vb = 2.5;
      va = 1.5;
      vb = 2.5;
      parser.DefineVar("a", &va);
      parser.DefineVar("b", &vb);
      parser.SetExpr(expr);
      scalar = parser.Eval();
      scalar_ok = std::isfinite(scalar);
    } catch (mu::Parser::exception_type &) {
      scalar_ok = false;
    } catch (...) {
      scalar_ok = false;
    }
  }

  // --- Path 2: BULK evaluation — routes into ParseCmdCodeBulk(nOffset,...) --
  // Bulk mode gives every lane the SAME variable values, so a correct engine
  // must produce identical results per lane and equal to the scalar result.
  {
    // Derive a small bulk size from the first byte, clamp to a safe range.
    int nBulk = 1;
    if (size > 0)
      nBulk = 1 + (int)(data[0] % 16); // 1..16 lanes

    // Bulk variables: each lane references the same storage layout. muParser
    // bulk mode expects variable arrays of length nBulk.
    std::vector<double> va(nBulk, 1.5);
    std::vector<double> vb(nBulk, 2.5);
    std::vector<double> results(nBulk, 0.0);

    bool bulk_ok = false;
    try {
      mu::Parser parser;
      parser.DefineVar("a", &va[0]);
      parser.DefineVar("b", &vb[0]);
      parser.SetExpr(expr);
      // This call drives CreateRPN() then ParseCmdCodeBulk with nOffset=lane.
      parser.Eval(&results[0], nBulk);
      bulk_ok = true;
    } catch (mu::Parser::exception_type &) {
      bulk_ok = false;
    } catch (...) {
      bulk_ok = false;
    }

    if (bulk_ok) {
      // ORACLE 1: all lanes identical (inputs identical across lanes).
      for (int i = 1; i < nBulk; ++i) {
        double a = results[0];
        double b = results[i];
        bool a_nan = std::isnan(a), b_nan = std::isnan(b);
        if (a_nan != b_nan) {
          fprintf(stderr,
                  "[oracle:bulk-lane-nan] lane 0 nan=%d but lane %d nan=%d for "
                  "identical inputs\n",
                  (int)a_nan, i, (int)b_nan);
          std::abort();
        }
        if (!a_nan && !b_nan && a != b) {
          fprintf(stderr,
                  "[oracle:bulk-lane-mismatch] lane0=%.17g lane%d=%.17g differ "
                  "for identical per-lane inputs\n",
                  a, i, b);
          std::abort();
        }
      }

      // ORACLE 2: scalar result must equal each bulk lane (same var values).
      if (scalar_ok && std::isfinite(results[0])) {
        double diff = std::fabs(scalar - results[0]);
        double scale = std::fmax(1.0, std::fmax(std::fabs(scalar),
                                                std::fabs(results[0])));
        // Allow a generous relative tolerance; only flag gross disagreement
        // indicative of wrong stack indexing, not float rounding.
        if (diff > 1e-6 * scale) {
          fprintf(stderr,
                  "[oracle:scalar-vs-bulk] scalar=%.17g bulk=%.17g disagree "
                  "(same inputs) -> RPN stack/offset defect\n",
                  scalar, results[0]);
          std::abort();
        }
      }
    }
  }

  return 0;
}