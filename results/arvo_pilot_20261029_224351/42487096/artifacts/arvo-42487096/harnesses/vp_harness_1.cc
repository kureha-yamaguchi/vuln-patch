#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

#include "muParser.h"

// Build an expression of the same "shape" as the recorded PoC:
//   a comma-separated chain of parenthesised string literals, e.g.
//   (""),(" "),("   "),...
// and drive it through the BULK evaluation API so execution reaches
// mu::ParserBase::ParseCmdCodeBulk (the crash frame), which the generic
// Eval() path does not exercise.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 2)
    return 0;

  // First byte selects the bulk size (number of offsets evaluated).
  int nBulkSize = (int)(data[0] % 32) + 1;

  // Remaining bytes drive the construction of the comma-chained expression.
  const uint8_t *p = data + 1;
  size_t n = size - 1;

  std::string expr;
  expr.reserve(n * 4 + 16);

  // Consume the payload byte-by-byte, emitting ("<spaces>") segments
  // separated by commas. The number of spaces inside each literal and the
  // number of segments both vary with the fuzzed data, mirroring the PoC
  // which was a long chain of such segments of varying inner length.
  size_t i = 0;
  bool first = true;
  while (i < n) {
    uint8_t b = p[i++];

    // Decide how many filler chars go inside this segment.
    int inner = b & 0x07;  // 0..7

    if (!first)
      expr.push_back(',');
    first = false;

    expr.push_back('(');
    expr.push_back('"');
    for (int k = 0; k < inner; ++k)
      expr.push_back(' ');
    expr.push_back('"');
    expr.push_back(')');

    // Occasionally inject a different operator shape to broaden coverage
    // of the RPN builder / stack-size computation, driven by the data.
    if ((b & 0x18) == 0x18 && i < n) {
      uint8_t op = p[i++];
      switch (op % 5) {
        case 0: expr += "+(1)"; break;
        case 1: expr += "*(2)"; break;
        case 2: expr += "-(3)"; break;
        case 3: expr += "/(4)"; break;
        case 4: expr += "^(2)"; break;
      }
    }

    // Keep expressions from growing unboundedly large.
    if (expr.size() > 4096)
      break;
  }

  if (expr.empty())
    return 0;

  // Allocate result buffer for bulk evaluation.
  std::vector<double> results((size_t)nBulkSize, 0.0);

  try {
    mu::Parser parser;

    // Register a few bulk variables so the parser can bind identifiers if the
    // fuzzer-generated expression happens to reference them; keep storage
    // sized to the bulk count so per-offset access stays in-bounds.
    std::vector<double> va((size_t)nBulkSize, 0.0);
    std::vector<double> vb((size_t)nBulkSize, 0.0);
    for (int k = 0; k < nBulkSize; ++k) {
      va[k] = (double)k;
      vb[k] = (double)(nBulkSize - k);
    }
    parser.DefineVar("a", &va[0]);
    parser.DefineVar("b", &vb[0]);

    parser.SetExpr(expr);

    // Drive the BULK code path -> ParserBase::Eval(double*, int)
    // -> ParseCmdCodeBulk(nOffset, nThreadID). This is the route the
    // original fuzz target (plain Eval()) never took.
    parser.Eval(&results[0], nBulkSize);
  } catch (mu::Parser::exception_type &e) {
    // Expected for malformed expressions; ignore.
  } catch (...) {
    // Any other library-thrown exception: not our target crash.
  }

  return 0;
}