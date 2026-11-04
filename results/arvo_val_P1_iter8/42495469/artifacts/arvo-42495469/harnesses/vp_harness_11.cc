#include <fuzzer/FuzzedDataProvider.h>
#include <memory>
#include <sstream>
#include <string>
#include <GraphMol/MolPickler.h>

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include <GraphMol/FileParsers/FileParsers.h>
#include <GraphMol/FileParsers/FileParserUtils.h>
#include <GraphMol/FileParsers/MolSupplier.h>

namespace {

const char *kPrefixes[] = {"atom.prop.", "atom.iprop.", "atom.dprop.",
                           "atom.bprop."};

// Build the atom-list token string. The fuzzer owns the token count and
// the token values (deliberately not tied to the atom count).
std::string buildTokens(const uint8_t *data, size_t size, unsigned numTokens,
                        uint8_t mode) {
  std::string out;
  if (mode & 0x2) {
    // raw mode: the fuzz bytes themselves are the list (minus record breakers)
    for (size_t i = 3; i < size && i < 4096; ++i) {
      char c = static_cast<char>(data[i]);
      if (c == '\r' || c == '\0') c = ' ';
      if (c == '$') c = '#';
      if (c == '\n' && !out.empty() && out.back() == '\n') c = ' ';
      out.push_back(c);
    }
    return out;
  }
  if (mode & 0x1) {
    // explicit missing-value marker as the first token
    out += "[";
    if (size > 3 && (data[3] & 1)) out += "x";
    out += "] ";
  }
  for (unsigned i = 0; i < numTokens; ++i) {
    uint8_t b = size > 3 ? data[3 + (i % (size - 3))] : static_cast<uint8_t>(i);
    char buf[32];
    if (b < 0x10) {
      snprintf(buf, sizeof(buf), "n/a");
    } else if (b < 0x20) {
      snprintf(buf, sizeof(buf), "x");
    } else if (b < 0x30) {
      snprintf(buf, sizeof(buf), "%d.%d", static_cast<int8_t>(b), b & 7);
    } else {
      snprintf(buf, sizeof(buf), "%d", static_cast<int8_t>(b));
    }
    out += buf;
    out += ((b & 0x40) ? "\t" : " ");
  }
  return out;
}

std::string buildSdf(unsigned numAtoms, const std::string &propName,
                     const std::string &tokens) {
  std::string s;
  s += "\n  fuzz\n\n";
  char buf[128];
  snprintf(buf, sizeof(buf), "%3u%3u  0  0  0  0  0  0  0  0999 V2000\n",
           numAtoms, 0u);
  s += buf;
  for (unsigned i = 0; i < numAtoms; ++i) {
    s += "    0.0000    0.0000    0.0000 C   0  0  0  0  0  0  0  0  0  0  0  0\n";
  }
  s += "M  END\n";
  s += "> <" + propName + ">\n";
  s += tokens;
  s += "\n\n$$$$\n";
  return s;
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 3) return 0;

  // ---- carve controlling fields ----
  unsigned numAtoms = data[0];                        // full 0..255 range
  unsigned numTokens = data[1] | ((data[2] & 0x80) ? 0x100u : 0u);
  uint8_t mode = data[2];
  const char *prefix = kPrefixes[(data[2] >> 2) & 3];
  std::string propName = std::string(prefix) + "P";
  std::string tokens = buildTokens(data, size, numTokens, mode);

  // ---- new route: SDF supplier -> property list processing ----
  {
    std::string sdf = buildSdf(numAtoms, propName, tokens);
    try {
      RDKit::SDMolSupplier suppl;
      suppl.setData(sdf, false, false, (mode & 0x10) != 0);
      unsigned guard = 0;
      while (!suppl.atEnd() && guard++ < 4) {
        std::unique_ptr<RDKit::ROMol> m;
        try {
          m.reset(suppl.next());
        } catch (...) {
          continue;
        }
        if (!m) continue;
        // re-apply directly with the other typed variants
        try {
          RDKit::FileParserUtils::applyMolListPropToAtoms<std::string>(
              *m, propName, prefix);
        } catch (...) {
        }
        try {
          RDKit::FileParserUtils::applyMolListPropToAtoms<int>(*m, propName,
                                                               prefix);
        } catch (...) {
        }
      }
    } catch (...) {
    }
  }

  // ---- anchor: same byte mapping as the reference harness ----
  FuzzedDataProvider fdp(data, size);
  std::string serializedMolString = fdp.ConsumeRemainingBytesAsString();
  try {
    RDKit::ROMol result;
    RDKit::MolPickler::molFromPickle(serializedMolString, result);
    // Drive the depickled molecule (whose atom count came from the stream)
    // through the property-list applier with fuzzer-owned token counts.
    try {
      result.setProp(propName, tokens);
      RDKit::FileParserUtils::applyMolListPropToAtoms<double>(result, propName,
                                                              prefix);
      RDKit::FileParserUtils::applyMolListPropToAtoms<bool>(result, propName,
                                                            prefix);
    } catch (...) {
    }
  } catch (...) {
  }

  return 0;
}