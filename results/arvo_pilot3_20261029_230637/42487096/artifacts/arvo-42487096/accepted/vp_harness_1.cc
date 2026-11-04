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
#include <vector>

#include "muParser.h"

// The original crash is a heap-buffer-overflow READ in ParseCmdCodeBulk,
// driven by a stack buffer (m_vStackBuffer) that CreateRPN() resizes based on
// the bytecode's computed max stack size. The root cause: for certain
// expressions the stack index (sidx) walked in ParseCmdCode / ParseCmdCodeBulk
// exceeds the allocated stack buffer size (an off-by / miscount between what
// CreateRPN reserves and what the interpreter loop actually touches).
//
// The reference harness only ever calls parser.Eval() in scalar (non-bulk)
// mode via ParseCmdCode. ParseCmdCodeBulk is reached only through the
// *bulk* evaluation entry point Eval(results, nBulkSize), which the reference
// harness never exercises. This harness anchors on the exact same
// bytes->SetExpr mapping (so the recorded PoC remains a valid seed), then
// diverges by driving the same parsed state through the bulk evaluator and
// other sibling entry points, opening the under-fuzzed route into
// ParseCmdCodeBulk.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Anchor: same bytes->string mapping as the reference harness.
  std::string line_string((const char *)data, size);

  // Use a couple of leading bytes (if present) to vary the bulk size and the
  // set of variables bound, so the fuzzer's mutations explore stack-index
  // behaviour across different RPN shapes. This does NOT re-encode the
  // expression itself -- the whole input is still handed to SetExpr.
  int nBulk = 4;
  if (size >= 1) {
    nBulk = (data[0] % 16) + 1;  // 1..16
  }

  try {
    mu::Parser parser;

    // Provide a few bound variables so expressions that reference variables
    // (cmVAR / cmVARPOW / cmVARMUL / cmASSIGN) build real variable tokens and
    // drive the per-row pointer arithmetic (pTok->Val.ptr + nOffset) inside
    // ParseCmdCodeBulk.
    std::vector<mu::value_type> a(nBulk, 1.0);
    std::vector<mu::value_type> b(nBulk, 2.0);
    std::vector<mu::value_type> c(nBulk, 3.0);
    parser.DefineVar("a", a.data());
    parser.DefineVar("b", b.data());
    parser.DefineVar("c", c.data());
    parser.DefineVar("x", a.data());
    parser.DefineVar("y", b.data());

    parser.SetExpr(line_string);

    // 1) Scalar evaluation: this follows ParseString -> CreateRPN ->
    //    ParseCmdCode (the route the reference harness exercises). Keeping it
    //    ensures the parsed/RPN state is realized the same way the PoC expects.
    try {
      parser.Eval();
    } catch (mu::Parser::exception_type &) {
      // ignore evaluation/parse errors
    }

    // 2) Bulk evaluation: this is the sibling route that reaches
    //    ParseCmdCodeBulk via the function-pointer dispatch (m_pParseFormula)
    //    not visible to the static call graph. The same RPN / stack-size
    //    assumptions apply, so an under-sized stack buffer overflows here too.
    std::vector<mu::value_type> results(nBulk, 0.0);
    try {
      parser.Eval(results.data(), nBulk);
    } catch (mu::Parser::exception_type &) {
      // ignore
    }

    // 3) Re-entrant / repeated use: re-run both modes to catch state that is
    //    cached across calls (m_vStackBuffer is allocated in CreateRPN and
    //    reused; m_pParseFormula is a cached dispatch pointer).
    try {
      parser.Eval();
    } catch (mu::Parser::exception_type &) {
    }
    try {
      std::vector<mu::value_type> results2(nBulk, 0.0);
      parser.Eval(results2.data(), nBulk);
    } catch (mu::Parser::exception_type &) {
    }

  } catch (mu::Parser::exception_type &) {
    // Skip logging errors to avoid log spam.
  } catch (...) {
    // Any other library-thrown exception: swallow so only sanitizer-detected
    // memory errors surface as crashes.
  }

  return 0;
}