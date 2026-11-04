#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

#include "muParser.h"

// Drive mu::Parser bulk-mode evaluation (Eval(results, nBulkSize)),
// which internally dispatches to ParserBase::ParseCmdCodeBulk — the
// crash frame from the original PoC. The plain Eval() path never
// reaches ParseCmdCodeBulk, so we must use the bulk overload and
// bind variables so cmVAR/cmASSIGN tokens with +nOffset indexing run.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 2)
    return 0;

  // First byte selects a small bulk size (1..8). Bulk size drives how
  // many parallel evaluations run and how m_vStackBuffer is partitioned
  // across threads/offsets in ParseCmdCodeBulk.
  int nBulkSize = (data[0] % 8) + 1;

  // Second byte selects how many variables we bind (0..4). Variables let
  // the expression emit cmVAR / cmASSIGN tokens whose evaluation in bulk
  // mode dereferences ptr + nOffset.
  int nVars = data[1] % 5;

  // Remainder is the expression text (same "shape" as the PoC: a stream
  // of string-arg function calls, parens and comma operators). We let the
  // fuzzer vary the actual bytes rather than replaying the recorded PoC.
  const uint8_t *exprData = data + 2;
  size_t exprLen = size - 2;

  std::string expr((const char *)exprData, exprLen);

  // Backing storage for bulk results: must be at least nBulkSize wide.
  std::vector<double> results(nBulkSize, 0.0);

  // Backing storage for bound variables. Bulk mode reads var.ptr[nOffset]
  // for nOffset in [0, nBulkSize), so each variable needs nBulkSize slots.
  std::vector<std::vector<double>> varStorage;
  varStorage.reserve(nVars);
  for (int i = 0; i < nVars; ++i)
    varStorage.emplace_back(nBulkSize, 1.0 + i);

  try {
    mu::Parser parser;

    // Bind variables a,b,c,d so the tokenizer accepts them in expressions.
    static const char *names[] = {"a", "b", "c", "d"};
    for (int i = 0; i < nVars; ++i)
      parser.DefineVar(names[i], varStorage[i].data());

    parser.SetExpr(expr);

    // Bulk-mode evaluation: this is the path that lands in
    // ParseCmdCodeBulk(nOffset, nThreadID).
    parser.Eval(results.data(), nBulkSize);
  } catch (mu::Parser::exception_type &e) {
    // Parse/eval errors are expected for most random inputs; ignore.
  } catch (...) {
    // Any other library-level exception: ignore to avoid false positives.
  }

  return 0;
}