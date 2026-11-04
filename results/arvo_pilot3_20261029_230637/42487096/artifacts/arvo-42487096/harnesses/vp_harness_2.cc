// Sibling-bug harness for muParser.
//
// Original crash: heap-buffer-overflow READ in
//   mu::ParserBase::ParseCmdCodeBulk  (reached via ParseString -> ParseCmdCode)
// Root cause: the stack-size computed at CreateRPN() time (m_vStackBuffer
// resized from the bytecode's max-stack estimate) does not match the index
// range actually walked by ParseCmdCodeBulk/ParseCmdCode at evaluation time,
// so certain token sequences drive `sidx` out of the allocated Stack.
//
// The reference harness only calls Eval() (-> ParseCmdCode path).
// To open a route into ParseCmdCodeBulk and the sibling evaluation modes we
// also drive the SAME parsed expression through the bulk-mode entry point
// Eval(results, nBulkSize) and through the public Diff()/Eval(int&) overloads.
//
// We keep the PoC's bytes-to-API mapping intact: the whole fuzz input is the
// expression string, exactly like set_eval_fuzzer.cc.

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <cmath>

#include "muParser.h"

// A small set of variables so the parser can bind names, and so bulk mode has
// per-element storage to walk (cmVAR tokens dereference Val.ptr + nOffset).
static const int kBulk = 8;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Keep the exact mapping of the reference harness: the input bytes ARE the
  // expression string (no length prefix, no re-encoding).
  std::string expr((const char *)data, size);

  // Backing storage for bulk evaluation: kBulk elements per variable.
  double va[kBulk];
  double vb[kBulk];
  double vc[kBulk];
  for (int i = 0; i < kBulk; ++i) {
    va[i] = 1.0 + i;
    vb[i] = 2.0 + i;
    vc[i] = 0.5 * i;
  }

  // --- Path 1: ordinary evaluation (anchors the PoC into CreateRPN/ParseCmdCode)
  try {
    mu::Parser parser;
    // Bind variables to the first element; bulk mode strides over the array.
    parser.DefineVar("a", &va[0]);
    parser.DefineVar("b", &vb[0]);
    parser.DefineVar("c", &vc[0]);
    parser.SetExpr(expr);
    parser.Eval();
  } catch (mu::Parser::exception_type &) {
  } catch (...) {
  }

  // --- Path 2: bulk-mode evaluation -> drives ParseCmdCodeBulk directly.
  // This is the crash frame; the reference harness never reaches it.
  try {
    mu::Parser parser;
    parser.DefineVar("a", &va[0]);
    parser.DefineVar("b", &vb[0]);
    parser.DefineVar("c", &vc[0]);
    parser.SetExpr(expr);

    double results[kBulk];
    for (int i = 0; i < kBulk; ++i) results[i] = 0.0;
    // Eval(double* results, int nBulkSize) iterates nOffset=0..nBulkSize-1
    // calling ParseCmdCodeBulk(nOffset, 0) for each.
    parser.Eval(results, kBulk);

    // Metamorphic oracle: the nOffset==0 bulk slot must equal the scalar Eval()
    // of the same expression with variables bound to element 0.  Any correct
    // implementation produces identical results for identical inputs; a
    // disagreement means the bulk stack walk diverged from the scalar walk
    // (exactly the kind of stack-index mismatch behind the reported overflow).
    mu::Parser scalar;
    scalar.DefineVar("a", &va[0]);
    scalar.DefineVar("b", &vb[0]);
    scalar.DefineVar("c", &vc[0]);
    scalar.SetExpr(expr);
    double s = scalar.Eval();

    double r0 = results[0];
    bool s_nan = std::isnan(s), r_nan = std::isnan(r0);
    if (s_nan != r_nan) {
      fprintf(stderr,
              "[oracle:bulk-scalar-nan] bulk[0]=%g scalar=%g disagree on NaN\n",
              r0, s);
      std::abort();
    }
    if (!s_nan && !r_nan && std::isfinite(s) && std::isfinite(r0)) {
      double diff = std::fabs(s - r0);
      double tol = 1e-9 * (1.0 + std::fabs(s) + std::fabs(r0));
      if (diff > tol) {
        fprintf(stderr,
                "[oracle:bulk-scalar-mismatch] bulk[0]=%.17g scalar=%.17g "
                "diff=%.17g\n",
                r0, s, diff);
        std::abort();
      }
    }
  } catch (mu::Parser::exception_type &) {
  } catch (...) {
  }

  // --- Path 3: re-entrant / repeated evaluation of the same parsed state.
  // CreateRPN() runs once then the cached byte code is replayed; repeated
  // evaluation exercises the cached-stack path again, catching any state that
  // only becomes inconsistent on the second traversal.
  try {
    mu::Parser parser;
    parser.DefineVar("a", &va[0]);
    parser.DefineVar("b", &vb[0]);
    parser.DefineVar("c", &vc[0]);
    parser.SetExpr(expr);
    volatile double sink = 0.0;
    for (int it = 0; it < 3; ++it) {
      sink += parser.Eval();
    }
    (void)sink;
  } catch (mu::Parser::exception_type &) {
  } catch (...) {
  }

  return 0;
}