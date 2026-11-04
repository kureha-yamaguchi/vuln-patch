#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <cmath>

#include "muParser.h"

// This harness drives the muParser public API into the CreateRPN / ParseCmdCode /
// ParseCmdCodeBulk region (the crash region) but aims for a DIFFERENT finding than
// the already-known heap-buffer-overflow in ParseCmdCodeBulk.
//
// Root cause of the reported bug: the stack buffer that ParseCmdCode/ParseCmdCodeBulk
// index with sidx is sized from the bytecode's "max stack size" computed during
// CreateRPN. When that computed size disagrees with the actual stack excursion of
// the generated RPN (e.g. for certain nested / string-function / bulk constructs),
// the indexing walks off the vector.
//
// Rather than just re-trigger the same overflow via Eval(), we add metamorphic
// oracles that are true of ANY correct implementation and fire where no sanitizer
// does:
//
//   [oracle:determinism]  Eval() on the same expression twice must give the same
//                         result (same NaN-ness, same finite value). A stale/OOB
//                         stack read makes the result depend on uninitialized or
//                         out-of-bounds memory, so two evaluations can disagree
//                         without ASan firing (if the OOB read happens to land in
//                         valid-but-stale heap).
//
//   [oracle:bulk_vs_single] Bulk evaluation (which routes through ParseCmdCodeBulk,
//                         the actual crash frame) of a single-element batch must
//                         equal the plain single Eval() of the same expression.
//                         This drives ParseCmdCodeBulk on a legitimate path and
//                         checks a relation no sanitizer checks.

static bool same_value(double a, double b) {
  bool na = std::isnan(a), nb = std::isnan(b);
  if (na || nb) return na == nb;
  if (std::isinf(a) || std::isinf(b)) return a == b;
  // allow a tiny tolerance for floating differences from different code paths
  double diff = std::fabs(a - b);
  double scale = std::fabs(a) + std::fabs(b) + 1.0;
  return diff <= 1e-9 * scale;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Keep the PoC byte-to-API mapping: the whole input IS the expression string.
  std::string expr((const char *)data, size);

  // Guard against runaway memory from pathological huge expressions.
  if (expr.size() > 1 << 16) return 0;

  // ---- Path 1: single evaluation twice (determinism oracle) ----
  double r1 = 0.0, r2 = 0.0;
  bool ok1 = false, ok2 = false;
  {
    try {
      mu::Parser parser;
      parser.SetExpr(expr);
      r1 = parser.Eval();          // CreateRPN -> ParseCmdCode / ParseCmdCodeShort
      ok1 = true;
    } catch (mu::Parser::exception_type &) {
      ok1 = false;
    }
  }
  {
    try {
      mu::Parser parser;
      parser.SetExpr(expr);
      r2 = parser.Eval();
      ok2 = true;
    } catch (mu::Parser::exception_type &) {
      ok2 = false;
    }
  }

  if (ok1 && ok2) {
    if (!same_value(r1, r2)) {
      fprintf(stderr,
              "[oracle:determinism] Eval() gave different results on identical "
              "expression: %.17g vs %.17g\n",
              r1, r2);
      std::abort();
    }
  } else if (ok1 != ok2) {
    // Accept/reject decision must be stable for the same expression.
    fprintf(stderr,
            "[oracle:determinism] Eval() accepted the expression on one run and "
            "rejected it on another (ok1=%d ok2=%d)\n",
            (int)ok1, (int)ok2);
    std::abort();
  }

  if (!ok1) return 0;  // expression rejected; nothing more to compare.

  // ---- Path 2: bulk evaluation (routes through ParseCmdCodeBulk) ----
  // Eval(results, nBulkSize) is the public entry to the bulk code path -- the very
  // function named in the crash frame. Use a small batch so a single-element result
  // can be compared against the plain single Eval().
  const int kBulk = 3;
  double results[kBulk];
  for (int i = 0; i < kBulk; ++i) results[i] = 0.0;

  bool bulkOk = false;
  try {
    mu::Parser parser;
    parser.SetExpr(expr);
    // Bulk-mode evaluation. Internally iterates ParseCmdCodeBulk(nOffset, 0).
    parser.Eval(results, kBulk);
    bulkOk = true;
  } catch (mu::Parser::exception_type &) {
    bulkOk = false;
  }

  if (bulkOk) {
    // For an expression that does not reference the bulk index variable, every
    // element of the batch must equal the single-evaluation result.
    for (int i = 0; i < kBulk; ++i) {
      if (!same_value(results[i], r1)) {
        // Only report if the single result was itself well-defined (finite or NaN,
        // which same_value already handles). This divergence means ParseCmdCodeBulk
        // produced a different numeric answer than ParseCmdCode for the same RPN --
        // a stack-indexing / stale-read discrepancy that ASan may not catch.
        fprintf(stderr,
                "[oracle:bulk_vs_single] bulk element %d = %.17g disagrees with "
                "single Eval() = %.17g\n",
                i, results[i], r1);
        std::abort();
      }
    }
  }

  return 0;
}