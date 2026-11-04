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

// Oracle: a successfully depickled molecule must never carry ring info that
// references atoms/bonds outside the molecule, or mismatched ring vectors.
static void checkRingConsistency(RDKit::ROMol &mol, const char *where) {
  RDKit::RingInfo *ri = mol.getRingInfo();
  if (!ri || !ri->isInitialized()) return;
  const auto &aRings = ri->atomRings();
  const auto &bRings = ri->bondRings();
  if (aRings.size() != bRings.size()) {
    fprintf(stderr, "[oracle:ring-count-%s] atomRings=%zu bondRings=%zu\n",
            where, aRings.size(), bRings.size());
    std::abort();
  }
  const int nA = static_cast<int>(mol.getNumAtoms());
  const int nB = static_cast<int>(mol.getNumBonds());
  for (size_t r = 0; r < aRings.size(); ++r) {
    if (aRings[r].size() != bRings[r].size()) {
      fprintf(stderr, "[oracle:ring-len-%s] ring %zu atoms=%zu bonds=%zu\n",
              where, r, aRings[r].size(), bRings[r].size());
      std::abort();
    }
    for (int idx : aRings[r]) {
      if (idx < 0 || idx >= nA) {
        fprintf(stderr,
                "[oracle:ring-atom-%s] ring %zu atom idx %d not in [0,%d)\n",
                where, r, idx, nA);
        std::abort();
      }
    }
    for (int idx : bRings[r]) {
      if (idx < 0 || idx >= nB) {
        fprintf(stderr,
                "[oracle:ring-bond-%s] ring %zu bond idx %d not in [0,%d)\n",
                where, r, idx, nB);
        std::abort();
      }
    }
  }
}

// Build a non-empty molecule so that _depickle runs with directMap == false
// (bookmark-based mapping of ring atom/bond indices).
static void prepopulate(RDKit::RWMol &mol, unsigned int nAtoms) {
  for (unsigned int i = 0; i < nAtoms; ++i) {
    mol.addAtom(new RDKit::Atom(6), true, true);
  }
  for (unsigned int i = 1; i < nAtoms; ++i) {
    mol.addBond(i - 1, i, RDKit::Bond::SINGLE);
  }
  if (nAtoms > 2) {
    mol.addBond(0, nAtoms - 1, RDKit::Bond::SINGLE);
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  FuzzedDataProvider fdp(data, size);
  // Same bytes-to-API mapping as the reference harness.
  std::string serializedMolString = fdp.ConsumeRemainingBytesAsString();

  // Route H9: depickle the raw bytes into an already-populated molecule so
  // the SSSR section is resolved through getAtomWithBookmark /
  // getBondWithBookmark (directMap == false).
  {
    unsigned int nPre = 1 + static_cast<unsigned int>(size % 4);
    try {
      RDKit::RWMol pre;
      prepopulate(pre, nPre);
      RDKit::MolPickler::molFromPickle(serializedMolString,
                                       static_cast<RDKit::ROMol *>(&pre));
      checkRingConsistency(pre, "prepop");
    } catch (...) {
    }
  }

  // Anchor: fresh molecule (directMap == true), as the reference harness.
  RDKit::ROMol fresh;
  bool ok = false;
  try {
    RDKit::MolPickler::molFromPickle(serializedMolString, &fresh);
    ok = true;
  } catch (...) {
  }
  if (!ok) return 0;
  checkRingConsistency(fresh, "fresh");

  // Re-entrant use: re-depickle the same bytes into the now non-empty
  // molecule (directMap == false with bookmarks coming from this pickle).
  try {
    RDKit::MolPickler::molFromPickle(serializedMolString, &fresh);
    checkRingConsistency(fresh, "reentrant");
  } catch (...) {
  }

  // Round trip the accepted molecule and depickle its canonical pickle into
  // a pre-populated molecule as well.
  try {
    std::string repickled;
    RDKit::MolPickler::pickleMol(fresh, repickled);
    RDKit::RWMol pre2;
    prepopulate(pre2, 3);
    RDKit::MolPickler::molFromPickle(repickled,
                                     static_cast<RDKit::ROMol *>(&pre2));
    checkRingConsistency(pre2, "roundtrip-prepop");
  } catch (...) {
  }

  return 0;
}