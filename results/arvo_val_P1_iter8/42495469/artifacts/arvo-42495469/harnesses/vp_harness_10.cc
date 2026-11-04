#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <memory>
#include <sstream>
#include <string>

#include <GraphMol/MolPickler.h>
#include <GraphMol/RWMol.h>
#include <GraphMol/ROMol.h>
#include <GraphMol/FileParsers/FileParsers.h>
#include <GraphMol/MolEnumerator/LinkNode.h>

// Build a minimal V3000 molblock carrying a fuzzer-controlled LINKNODE line.
// The LINKNODE tokens (minRep maxRep nBonds <atom pairs...>) are taken from the
// fuzz bytes; the nBonds field (data[2]) is the embedded count that
// getMolLinkNodes trusts and uses to index data[] via 3 + 2*data[2].
static std::string buildMolBlock(const uint8_t *data, size_t size) {
  // Interpret the fuzz bytes as whitespace-separated LINKNODE token text.
  // Keep it textual so the fuzzer can discover meaningful integer tokens.
  std::string linkText;
  linkText.reserve(size);
  for (size_t i = 0; i < size; i++) {
    uint8_t c = data[i];
    // Map bytes into digits, spaces, and separators the LINKNODE parser uses.
    if (c < 10) {
      linkText.push_back(static_cast<char>('0' + c));
    } else if (c < 20) {
      linkText.push_back(' ');
    } else if (c < 30) {
      linkText.push_back('|');
    } else {
      linkText.push_back(static_cast<char>('0' + (c % 10)));
    }
  }
  if (linkText.empty()) {
    linkText = "1 3 2 1 2 1 3";
  }

  // A tiny but structurally-valid V3000 molblock with a couple of atoms/bonds.
  std::ostringstream os;
  os << "\n";
  os << "  Mrv  \n";
  os << "\n";
  os << "  0  0  0  0  0  0            999 V3000\n";
  os << "M  V30 BEGIN CTAB\n";
  os << "M  V30 COUNTS 3 2 0 0 0\n";
  os << "M  V30 BEGIN ATOM\n";
  os << "M  V30 1 C 0 0 0 0\n";
  os << "M  V30 2 C 1 0 0 0\n";
  os << "M  V30 3 C 2 0 0 0\n";
  os << "M  V30 END ATOM\n";
  os << "M  V30 BEGIN BOND\n";
  os << "M  V30 1 1 1 2\n";
  os << "M  V30 2 1 2 3\n";
  os << "M  V30 END BOND\n";
  // LINKNODE line: the value text is fuzzer-controlled.
  os << "M  V30 LINKNODE " << linkText << "\n";
  os << "M  V30 END CTAB\n";
  os << "M  END\n";
  return os.str();
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // ---- Route 1 (NEW): text MOL parse -> molFileLinkNodes -> getMolLinkNodes
  // Drives the same "trust-the-embedded-count" root cause through a different
  // public entry point (MolBlockToMol) and a sibling parser (getMolLinkNodes).
  try {
    std::string molblock = buildMolBlock(data, size);
    bool sanitize = (size & 1) != 0;
    bool removeHs = (size & 2) != 0;
    std::unique_ptr<RDKit::RWMol> m(
        RDKit::MolBlockToMol(molblock, sanitize, removeHs, false));
    if (m) {
      // Non-strict so bad_lexical_cast / bad counts don't throw; this lets the
      // index arithmetic 3 + 2*data[2] run on attacker-chosen nBonds values.
      std::vector<RDKit::MolEnumerator::LinkNode> nodes =
          RDKit::MolEnumerator::utils::getMolLinkNodes(*m, /*strict=*/false);
      (void)nodes;
      // Also exercise the strict path to reach the throwing / UNDER_CONSTRUCTION
      // branches with controlled nBonds.
      std::vector<RDKit::MolEnumerator::LinkNode> nodes2 =
          RDKit::MolEnumerator::utils::getMolLinkNodes(*m, /*strict=*/true);
      (void)nodes2;
    }
  } catch (...) {
    // Library may legitimately throw on malformed LINKNODE / molblock.
  }

  // ---- Route 2 (ANCHOR): keep the reference harness's exact byte-to-API
  // mapping so the recorded pickle PoC still drives molFromPickle unchanged.
  try {
    std::string serializedMolString(reinterpret_cast<const char *>(data), size);
    RDKit::ROMol result;
    RDKit::MolPickler::molFromPickle(serializedMolString, result);
  } catch (...) {
  }

  return 0;
}