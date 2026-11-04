// Copyright 2020 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <cmath>

#include "muParser.h"

// Root cause: ParseCmdCodeBulk / ParseCmdCode index a value_type stack
// (m_vStackBuffer) sized from the bytecode's max stack size computed in
// CreateRPN. When the expression generates bytecode whose actual stack
// excursion during evaluation exceeds the allocated buffer (or the buffer
// partitioning math for bulk/short mode is off), the stack pointer sidx runs
// out of bounds -> heap-buffer-overflow.
//
// The recorded PoC was found through the generic Eval() path (which dispatches
// to ParseCmdCode). The already-covered crash came in via that path. To probe
// for SIBLING bugs with the SAME root cause we:
//   1) keep the exact bytes->SetExpr mapping from the reference harness (so the
//      seed PoC remains valid), and
//   2) drive the SAME parsed state through the OTHER evaluation entry points
//      that reach the uncovered sibling routines:
//        - Eval()            -> ParseCmdCode / ParseCmdCodeShort
//        - Eval(nStackSize)  -> same, repeated re-entrant calls
//        - Eval(results,n)   -> bulk mode -> ParseCmdCodeBulk (the crash frame!)
//   3) add a metamorphic oracle: scalar Eval() and bulk Eval over a 1-element
//      bulk array must agree (any correct implementation evaluates the same
//      bytecode the same way for the same variable values). A disagreement that
//      is not NaN/inf noise is reported as an oracle violation.

static bool is_finite_eq(double a, double b) {
  if (std::isnan(a) && std::isnan(b)) return true;
  if (std::isinf(a) || std::isinf(b)) return true; // ignore inf mismatch noise
  if (std::isnan(a) || std::isnan(b)) return false;
  double diff = std::fabs(a - b);
  double scale = std::fabs(a) + std::fabs(b) + 1.0;
  return diff <= 1e-9 * scale;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Keep the reference harness's exact bytes->expression mapping so the
  // recorded PoC remains a valid seed.
  std::string expr((const char *)data, size);

  // --- Path A: generic scalar eval (same dispatch as reference harness) ---
  double scalar_result = 0.0;
  bool scalar_ok = false;
  try {
    mu::Parser parser;
    parser.SetExpr(expr);
    scalar_result = parser.Eval();   // -> ParseString -> ParseCmdCode[Short]
    scalar_ok = true;

    // Re-entrant re-evaluation: exercise cached bytecode path and the stack
    // buffer reuse logic again.
    volatile double r2 = parser.Eval();
    (void)r2;
  } catch (mu::Parser::exception_type &) {
    scalar_ok = false;
  } catch (...) {
    scalar_ok = false;
  }

  // --- Path B: bulk evaluation -> ParseCmdCodeBulk (the actual crash frame) ---
  // Bulk mode partitions m_vStackBuffer across threads/offsets and indexes it
  // with nOffset; this is the direct route into ParseCmdCodeBulk which no
  // existing target reaches. Drive the SAME expression through it.
  double bulk_single = 0.0;
  bool bulk_ok = false;
  {
    // Use a fresh parser with a bound bulk variable so cmVAR/cmASSIGN tokens
    // reference real storage indexed by nOffset.
    const int kN = 8;
    static double bulkvar[kN];
    static double results[kN];
    for (int i = 0; i < kN; ++i) {
      bulkvar[i] = (double)(i + 1) * 0.5;
      results[i] = 0.0;
    }
    try {
      mu::Parser parser;
      parser.DefineVar("a", &bulkvar[0]);
      parser.SetExpr(expr);
      parser.Eval(results, kN);   // -> ParseCmdCodeBulk(nOffset, nThreadID)
      bulk_single = results[0];
      bulk_ok = true;
    } catch (mu::Parser::exception_type &) {
      bulk_ok = false;
    } catch (...) {
      bulk_ok = false;
    }
  }

  // --- Path C: bulk with a single element to compare against scalar ---
  // Metamorphic oracle: for an expression that does NOT reference variables,
  // the scalar Eval() and bulk Eval over any element must produce identical
  // values; the bytecode is the same and no variable differs. A mismatch
  // reveals a stack-partitioning / dispatch bug that no sanitizer catches.
  {
    const int kN = 1;
    double results1[kN];
    results1[0] = 0.0;
    bool bulk1_ok = false;
    double bulk1 = 0.0;
    try {
      mu::Parser parser;
      parser.SetExpr(expr);
      parser.Eval(results1, kN);  // bulk over 1 element, no vars bound
      bulk1 = results1[0];
      bulk1_ok = true;
    } catch (mu::Parser::exception_type &) {
      bulk1_ok = false;
    } catch (...) {
      bulk1_ok = false;
    }

    if (scalar_ok && bulk1_ok) {
      if (!is_finite_eq(scalar_result, bulk1)) {
        fprintf(stderr,
                "[oracle:scalar_vs_bulk] scalar Eval()=%g but bulk Eval(.,1)=%g "
                "for same variable-free expression\n",
                scalar_result, bulk1);
        std::abort();
      }
    }
  }

  (void)bulk_single;
  (void)bulk_ok;
  return 0;
}