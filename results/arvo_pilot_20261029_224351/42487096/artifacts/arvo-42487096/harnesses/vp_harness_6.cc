#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

#include "muParser.h"

// Drive muParser into bulk-mode evaluation (ParseCmdCode -> ParseCmdCodeBulk),
// which the stock set_eval_fuzzer never exercises. The PoC shape is a long
// comma-chain of string-function calls, e.g. (""),(" "),("   "),...
// We build inputs of that same shape but let the fuzzer vary the bytes, and
// evaluate in bulk mode so that the per-bulk stack buffer sizing in CreateRPN
// is exercised against the actual stack usage in ParseCmdCodeBulk.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 2)
    return 0;

  // Build the expression string directly from the fuzzed bytes so the fuzzer
  // can discover arbitrary token sequences, while still being heavily biased
  // toward the PoC's comma-chain / string-literal / parenthesis structure.
  std::string expr;
  expr.reserve(size + 16);

  for (size_t i = 0; i < size; ++i) {
    unsigned char c = data[i];
    // Map a chunk of the byte space onto the structural characters that the
    // PoC relied upon, so we readily reproduce chains like (""),(" "),(...)
    switch (c % 16) {
      case 0: expr.push_back('('); break;
      case 1: expr.push_back(')'); break;
      case 2: expr.push_back(','); break;
      case 3: expr.push_back('"'); break;
      case 4: expr.push_back(' '); break;
      case 5: expr.push_back('+'); break;
      case 6: expr.push_back('*'); break;
      case 7: expr.push_back('-'); break;
      case 8: expr.push_back('/'); break;
      case 9: expr.push_back('?'); break; // ternary -> cmIF/cmELSE
      case 10: expr.push_back(':'); break;
      case 11: expr.push_back('a'); break; // variable name char
      case 12: expr.push_back('1'); break;
      case 13: expr.push_back('='); break; // assignment -> cmASSIGN (uses nOffset)
      case 14: expr.push_back('<'); break;
      case 15: expr.push_back('>'); break;
      default: break;
    }
  }

  if (expr.empty())
    return 0;

  // Bulk size derived from the first byte; keep it modest but > 1 so that we
  // actually take the bulk evaluation path (nOffset / nThreadID indexing).
  int nBulkSize = (int)(data[0] % 64) + 1;
  if (nBulkSize < 1)
    nBulkSize = 1;

  try {
    mu::Parser parser;

    // Define a handful of variables so that cmVAR / cmASSIGN tokens with the
    // +nOffset indexing (the heart of the bulk-mode OOB) get created. Each
    // variable must point at an array of nBulkSize doubles.
    std::vector<double> va(nBulkSize, 1.0);
    std::vector<double> vb(nBulkSize, 2.0);
    std::vector<double> vc(nBulkSize, 3.0);
    parser.DefineVar("a", va.data());
    parser.DefineVar("b", vb.data());
    parser.DefineVar("c", vc.data());

    parser.SetExpr(expr);

    std::vector<double> results(nBulkSize, 0.0);
    // This routes through CreateRPN -> ParseCmdCode -> ParseCmdCodeBulk,
    // the under-fuzzed region named in the crash report.
    parser.Eval(results.data(), nBulkSize);
  } catch (mu::Parser::exception_type &e) {
    // Parser-level errors are expected for most random inputs; ignore.
  } catch (...) {
    // Any other library-thrown exception is not our concern here.
  }

  return 0;
}