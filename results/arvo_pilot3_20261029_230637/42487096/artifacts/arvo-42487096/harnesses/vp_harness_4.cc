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

// Sibling-bug harness for the ParseCmdCodeBulk heap-buffer-overflow.
//
// ROOT CAUSE (as told by the crash report):
//   CreateRPN() sizes m_vStackBuffer by GetMaxStackSize(); ParseCmdCodeBulk
//   then walks the RPN and indexes Stack[sidx]/Stack[sidx+1] where `sidx` is
//   derived purely from the recorded opcodes. When the running stack index
//   exceeds the buffer that CreateRPN reserved, the per-opcode READ/WRITE runs
//   off the heap allocation -- the exact READ of size 8 the report shows.
//
// The reference harness only ever drives Eval() (ParseCmdCode path). The bulk
// evaluation path (ParseCmdCodeBulk) is reached through the public
// Parser::Eval(results, nBulkSize) overload with bound bulk variables, and
// through the single/short/non-bulk dispatch. We anchor on the PoC bytes-to-API
// mapping (whole input -> SetExpr string) and then diverge: we exercise the
// bulk evaluation entry point, repeated re-entry, and variable binding so the
// SAME parsed state is pushed through ParseCmdCodeBulk along a path the fix did
// not harden.
//
// We also add a metamorphic oracle: for any correct implementation, every row
// of a bulk evaluation that references identical variable values must produce
// the identical scalar result as a plain Eval() of the same expression. A
// disagreement that is not NaN-vs-NaN is reported as an oracle failure.

static const int kBulkRows = 8;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size == 0) return 0;

  // Anchor: identical bytes-to-API mapping as the reference harness.
  std::string expr((const char *)data, size);

  // --- Pass 1: scalar Eval() (ParseCmdCode / ParseCmdCodeShort path) ---------
  double scalar = 0.0;
  bool scalar_ok = false;
  try {
    mu::Parser parser;
    // Bind a handful of named variables so expressions referencing them parse
    // and so CreateRPN emits cmVAR/cmASSIGN opcodes (which exercise the
    // Stack[++sidx] / assign branches implicated in the overflow).
    double a = 1.0, b = 2.0, c = 3.0, d = 4.0;
    parser.DefineVar("a", &a);
    parser.DefineVar("b", &b);
    parser.DefineVar("c", &c);
    parser.DefineVar("d", &d);
    parser.SetExpr(expr);
    scalar = parser.Eval();
    scalar_ok = true;
  } catch (mu::Parser::exception_type &) {
    // Parse/eval rejected -- nothing to compare.
  } catch (...) {
  }

  // --- Pass 2: bulk Eval() (ParseCmdCodeBulk path) ---------------------------
  // Bind the same variables as bulk arrays filled with identical values so each
  // bulk row is semantically equal to the scalar evaluation above.
  double va[kBulkRows], vb[kBulkRows], vc[kBulkRows], vd[kBulkRows];
  double results[kBulkRows];
  for (int i = 0; i < kBulkRows; ++i) {
    va[i] = 1.0;
    vb[i] = 2.0;
    vc[i] = 3.0;
    vd[i] = 4.0;
    results[i] = 0.0;
  }

  bool bulk_ok = false;
  try {
    mu::Parser parser;
    parser.DefineVar("a", va);
    parser.DefineVar("b", vb);
    parser.DefineVar("c", vc);
    parser.DefineVar("d", vd);
    parser.SetExpr(expr);

    // This is the under-fuzzed entry point: it dispatches through
    // ParseCmdCodeBulk for every row, indexing m_vStackBuffer partitioned
    // across threads. This is the exact routine that overflowed.
    parser.Eval(results, kBulkRows);
    bulk_ok = true;

    // Re-entrant use: running the same parsed expression again must be stable
    // and must not re-trigger CreateRPN with a stale/undersized stack buffer.
    double results2[kBulkRows];
    parser.Eval(results2, kBulkRows);

    for (int i = 0; i < kBulkRows; ++i) {
      double r1 = results[i];
      double r2 = results2[i];
      bool nan1 = std::isnan(r1), nan2 = std::isnan(r2);
      if (nan1 != nan2 || (!nan1 && r1 != r2)) {
        fprintf(stderr,
                "[oracle:bulk-reentrant] row %d differs across repeated "
                "bulk Eval: %.17g vs %.17g\n",
                i, r1, r2);
        std::abort();
      }
    }

    // All bulk rows use identical variable values, so they must all agree.
    for (int i = 1; i < kBulkRows; ++i) {
      double r0 = results[0];
      double ri = results[i];
      bool nan0 = std::isnan(r0), nani = std::isnan(ri);
      if (nan0 != nani || (!nan0 && r0 != ri)) {
        fprintf(stderr,
                "[oracle:bulk-row-consistency] row 0 (%.17g) != row %d "
                "(%.17g) for identical variable values\n",
                r0, i, ri);
        std::abort();
      }
    }
  } catch (mu::Parser::exception_type &) {
    // Bulk parse/eval rejected -- consistent rejection is fine.
  } catch (...) {
  }

  // --- Metamorphic oracle: scalar vs bulk must agree -------------------------
  // Only compare when BOTH paths accepted the input; the two evaluation modes
  // must compute the same mathematical result for identical inputs.
  if (scalar_ok && bulk_ok) {
    double rb = results[0];
    bool nanS = std::isnan(scalar), nanB = std::isnan(rb);
    if (nanS != nanB) {
      fprintf(stderr,
              "[oracle:scalar-vs-bulk] NaN disagreement: scalar=%.17g "
              "bulk=%.17g\n",
              scalar, rb);
      std::abort();
    }
    if (!nanS && !nanB) {
      double diff = std::fabs(scalar - rb);
      double scale = std::fabs(scalar) + std::fabs(rb) + 1.0;
      // Tolerant comparison: both paths share the same float arithmetic, so a
      // genuine divergence indicates a real logic/overflow bug, not rounding.
      if (diff > 1e-9 * scale) {
        fprintf(stderr,
                "[oracle:scalar-vs-bulk] result mismatch: scalar=%.17g "
                "bulk=%.17g\n",
                scalar, rb);
        std::abort();
      }
    }
  }

  return 0;
}