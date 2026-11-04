#include <fuzzer/FuzzedDataProvider.h>
#include <memory>
#include <sstream>
#include <string>
#include <GraphMol/MolPickler.h>

#include <vector>
#include <GraphMol/RWMol.h>
#include <GraphMol/FileParsers/FileParserUtils.h>
#include <boost/algorithm/string.hpp>

namespace {

// Drive the header-only FileParserUtils::applyMolListPropToAtoms<T> sibling
// with a property-list string whose token count vs. atom count is controlled
// by the fuzzer.
void applyAllLists(RDKit::ROMol &mol, const std::string &value,
                   const std::string &mv) {
  static const std::string iPrefix = "atom.iprop.";
  static const std::string dPrefix = "atom.dprop.";
  static const std::string sPrefix = "atom.prop.";
  const std::string ipn = iPrefix + "Fz";
  const std::string dpn = dPrefix + "Fz";
  const std::string spn = sPrefix + "Fz";
  try {
    mol.setProp(ipn, value);
    RDKit::FileParserUtils::applyMolListPropToAtoms<int>(mol, ipn, iPrefix,
                                                         mv);
  } catch (...) {
  }
  try {
    mol.setProp(dpn, value);
    RDKit::FileParserUtils::applyMolListPropToAtoms<double>(mol, dpn, dPrefix,
                                                            mv);
  } catch (...) {
  }
  try {
    mol.setProp(spn, value);
    RDKit::FileParserUtils::applyMolListPropToAtoms<std::string>(
        mol, spn, sPrefix, mv);
  } catch (...) {
  }
}

std::unique_ptr<RDKit::RWMol> makeChain(unsigned int nAtoms) {
  std::unique_ptr<RDKit::RWMol> m(new RDKit::RWMol());
  for (unsigned int i = 0; i < nAtoms; ++i) {
    RDKit::Atom a(6);
    m->addAtom(&a, true, false);
  }
  return m;
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  FuzzedDataProvider fdp(data, size);
  // Same bytes-to-API mapping as the reference harness: whole input as string.
  std::string serializedMolString = fdp.ConsumeRemainingBytesAsString();

  // Fuzzer-controlled knobs derived from the same bytes (not consumed).
  unsigned int nAtomsA = size > 0 ? static_cast<unsigned int>(data[0]) : 0u;
  std::string mv = "n/a";
  if (size > 1 && (data[1] & 1)) {
    mv = std::string(1, static_cast<char>(data[1]));
  }

  // Count tokens exactly as applyMolListPropToAtoms will split them, so we
  // can deliberately hit the size==numAtoms+1 ("[marker]") branch and the
  // tokens > numAtoms+1 (index past the end) branch.
  std::vector<std::string> tokens;
  boost::split(tokens, serializedMolString, boost::is_any_of(" \t\n"),
               boost::token_compress_on);
  size_t nTok = tokens.size();

  // ---- New route: atom property-list application on synthetic molecules ----
  {
    auto m = makeChain(nAtomsA);
    applyAllLists(*m, serializedMolString, mv);
  }
  if (nTok > 0 && nTok <= 2048) {
    // tokens.size() == numAtoms + 1 -> missing-value-marker branch
    auto m1 = makeChain(static_cast<unsigned int>(nTok - 1));
    applyAllLists(*m1, serializedMolString, mv);
    // tokens.size() == numAtoms -> plain branch
    auto m2 = makeChain(static_cast<unsigned int>(nTok));
    applyAllLists(*m2, serializedMolString, mv);
    // tokens.size() > numAtoms + 1 -> atom index beyond molecule
    if (nTok >= 2) {
      auto m3 = makeChain(static_cast<unsigned int>(nTok - 2));
      applyAllLists(*m3, serializedMolString, mv);
    }
  }

  // ---- Anchor: depickle, then apply the same property list to the result ----
  try {
    RDKit::ROMol result;
    RDKit::MolPickler::molFromPickle(serializedMolString, result);
    if (result.getNumAtoms() <= 4096) {
      applyAllLists(result, serializedMolString, mv);
    }
  } catch (...) {
  }

  return 0;
}