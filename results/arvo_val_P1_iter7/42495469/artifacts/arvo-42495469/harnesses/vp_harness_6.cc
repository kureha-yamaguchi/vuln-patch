#include <fuzzer/FuzzedDataProvider.h>
#include <memory>
#include <sstream>
#include <string>
#include <GraphMol/MolPickler.h>

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <map>
#include <vector>

#include <GraphMol/RWMol.h>
#include <GraphMol/MolEnumerator/LinkNode.h>

namespace {

// Build a LINKNODE property string ("min max nBonds a1 a2 ...|...") whose
// count fields and atom-pair indices come straight from the fuzz bytes,
// over the full unsigned range (no clamping).
std::string buildLinkNodeText(FuzzedDataProvider &fdp) {
  std::string out;
  unsigned nNodes = fdp.ConsumeIntegralInRange<unsigned>(1, 4);
  for (unsigned n = 0; n < nNodes; ++n) {
    if (n) out += "|";
    unsigned mode = fdp.ConsumeIntegralInRange<unsigned>(0, 3);
    unsigned minRep, maxRep, nBonds;
    if (mode == 0) {
      // fully arbitrary header
      minRep = fdp.ConsumeIntegral<unsigned>();
      maxRep = fdp.ConsumeIntegral<unsigned>();
      nBonds = fdp.ConsumeIntegral<unsigned>();
    } else {
      // well-formed-ish header so we pass the early checks and hit indexing
      minRep = fdp.ConsumeIntegralInRange<unsigned>(1, 4);
      maxRep = minRep + fdp.ConsumeIntegralInRange<unsigned>(0, 4);
      nBonds = (mode == 3) ? fdp.ConsumeIntegral<unsigned>() : 2u;
    }
    out += std::to_string(minRep) + " " + std::to_string(maxRep) + " " +
           std::to_string(nBonds);
    unsigned nIdx = fdp.ConsumeIntegralInRange<unsigned>(0, 12);
    for (unsigned i = 0; i < nIdx; ++i) {
      unsigned v;
      if (fdp.ConsumeBool()) {
        v = fdp.ConsumeIntegral<unsigned>();
      } else {
        v = fdp.ConsumeIntegralInRange<unsigned>(0, 32);
      }
      out += " " + std::to_string(v);
    }
  }
  return out;
}

void probeLinkNodes(const RDKit::ROMol &mol) {
  for (int strict = 0; strict < 2; ++strict) {
    try {
      auto nodes = RDKit::MolEnumerator::utils::getMolLinkNodes(mol, strict);
      for (const auto &node : nodes) {
        if (node.minRep == 0 || node.maxRep < node.minRep) {
          fprintf(stderr,
                  "[oracle:linknode-counts] accepted node with min=%u max=%u\n",
                  node.minRep, node.maxRep);
          std::abort();
        }
      }
    } catch (...) {
    }
  }
  // atom index map variant
  try {
    std::map<unsigned, RDKit::Atom *> idxMap;
    for (const auto atom : mol.atoms()) {
      idxMap[atom->getIdx()] = atom;
    }
    auto nodes =
        RDKit::MolEnumerator::utils::getMolLinkNodes(mol, false, &idxMap);
    (void)nodes;
  } catch (...) {
  }
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Auxiliary view of the bytes to derive the LINKNODE dialect input.
  FuzzedDataProvider aux(data, size);
  std::string linkText = buildLinkNodeText(aux);
  unsigned nAtoms = aux.ConsumeIntegralInRange<unsigned>(0, 24);

  // 1) New route: hand-built molecule carrying a fuzzer-controlled
  //    molFileLinkNodes property, parsed by getMolLinkNodes.
  try {
    RDKit::RWMol m;
    for (unsigned i = 0; i < nAtoms; ++i) {
      RDKit::Atom a(6);
      m.addAtom(&a, false, false);
    }
    for (unsigned i = 1; i < nAtoms; ++i) {
      m.addBond(i - 1, i, RDKit::Bond::SINGLE);
    }
    m.setProp(RDKit::common_properties::molFileLinkNodes, linkText);
    probeLinkNodes(m);
  } catch (...) {
  }

  // 2) Anchor: whole input as a pickle, same mapping as the reference harness.
  FuzzedDataProvider fdp(data, size);
  std::string serializedMolString = fdp.ConsumeRemainingBytesAsString();

  try {
    RDKit::ROMol result;
    RDKit::MolPickler::molFromPickle(serializedMolString, result);
    // pickle may itself carry a molFileLinkNodes property
    probeLinkNodes(result);
    // then apply the fuzz-derived link-node text to the depickled molecule
    result.setProp(RDKit::common_properties::molFileLinkNodes, linkText);
    probeLinkNodes(result);
  } catch (...) {
  }

  return 0;
}