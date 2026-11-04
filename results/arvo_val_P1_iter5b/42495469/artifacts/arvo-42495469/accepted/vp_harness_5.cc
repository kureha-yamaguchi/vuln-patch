#include <fuzzer/FuzzedDataProvider.h>
#include <memory>
#include <sstream>
#include <string>
#include <GraphMol/MolPickler.h>

#include <GraphMol/RWMol.h>

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <vector>

// H4: depickle into a NON-EMPTY molecule, so _depickle runs with
// directMap == false and _addRingInfoFromPickle resolves ring atom/bond
// indices through getAtomWithBookmark / getBondWithBookmark instead of
// trusting the raw stream values.

namespace {

// Pre-populate a molecule so that mol->getNumAtoms() != 0 when depickling.
// The atom count is derived from the input size so it varies with mutations,
// but the pickle bytes themselves are never touched.
void buildSeedMol(RDKit::RWMol &mol, size_t salt) {
  unsigned int nAtoms = 1 + static_cast<unsigned int>(salt % 4);  // 1..4
  static const unsigned int elems[4] = {6, 6, 8, 7};
  for (unsigned int i = 0; i < nAtoms; ++i) {
    mol.addAtom(new RDKit::Atom(elems[i % 4]), true, true);
  }
  for (unsigned int i = 1; i < nAtoms; ++i) {
    mol.addBond(i - 1, i, RDKit::Bond::SINGLE);
  }
}

// Relation true of any correct depickler: every ring stored in RingInfo
// must reference atoms/bonds that exist in the molecule, and the atom and
// bond ring lists must be parallel.
void checkRingInfo(RDKit::ROMol &mol, const char *where) {
  RDKit::RingInfo *ri = mol.getRingInfo();
  if (!ri || !ri->isInitialized()) {
    return;
  }
  const auto &aRings = ri->atomRings();
  const auto &bRings = ri->bondRings();
  if (aRings.size() != bRings.size()) {
    fprintf(stderr, "[oracle:%s] atomRings (%zu) / bondRings (%zu) size mismatch\n",
            where, aRings.size(), bRings.size());
    std::abort();
  }
  const int nA = static_cast<int>(mol.getNumAtoms());
  const int nB = static_cast<int>(mol.getNumBonds());
  for (size_t r = 0; r < aRings.size(); ++r) {
    if (aRings[r].size() != bRings[r].size()) {
      fprintf(stderr, "[oracle:%s] ring %zu atom/bond length mismatch\n", where,
              r);
      std::abort();
    }
    for (int idx : aRings[r]) {
      if (idx < 0 || idx >= nA) {
        fprintf(stderr,
                "[oracle:%s] ring %zu has atom index %d outside [0,%d)\n",
                where, r, idx, nA);
        std::abort();
      }
    }
    for (int idx : bRings[r]) {
      if (idx < 0 || idx >= nB) {
        fprintf(stderr,
                "[oracle:%s] ring %zu has bond index %d outside [0,%d)\n",
                where, r, idx, nB);
        std::abort();
      }
    }
  }
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  FuzzedDataProvider fdp(data, size);
  // Same bytes-to-API mapping as the reference harness.
  std::string serializedMolString = fdp.ConsumeRemainingBytesAsString();

  // ---- New route: re-entrant depickle into a non-empty molecule ----------
  {
    RDKit::RWMol mol;
    buildSeedMol(mol, size);
    bool ok = false;
    try {
      RDKit::MolPickler::molFromPickle(serializedMolString,
                                       static_cast<RDKit::ROMol *>(&mol));
      ok = true;
    } catch (...) {
    }
    if (ok) {
      checkRingInfo(mol, "bookmark-path-1");
      // Repeated use: depickle the same bytes again into the now larger mol,
      // so ring info is appended on top of existing, populated RingInfo.
      bool ok2 = false;
      try {
        RDKit::MolPickler::molFromPickle(serializedMolString,
                                         static_cast<RDKit::ROMol *>(&mol));
        ok2 = true;
      } catch (...) {
      }
      if (ok2) {
        checkRingInfo(mol, "bookmark-path-2");
      }
    }
  }

  // ---- Anchor: the reference harness's original directMap route ----------
  try {
    RDKit::ROMol result;
    RDKit::MolPickler::molFromPickle(serializedMolString, result);
  } catch (...) {
  }

  return 0;
}