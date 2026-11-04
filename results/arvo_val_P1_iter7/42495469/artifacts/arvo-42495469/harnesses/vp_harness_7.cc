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

// Ring info rebuilt from pickle data must only name real atoms and bonds,
// and every ring needs as many bonds as atoms.
static void checkRingInfo(const RDKit::ROMol &mol, const char *tag) {
  RDKit::RingInfo *ri = mol.getRingInfo();
  if (!ri || !ri->isInitialized()) {
    return;
  }
  const RDKit::VECT_INT_VECT &aRings = ri->atomRings();
  const RDKit::VECT_INT_VECT &bRings = ri->bondRings();
  if (aRings.size() != bRings.size()) {
    fprintf(stderr, "[oracle:%s-ringcount] atomRings=%zu bondRings=%zu\n", tag,
            aRings.size(), bRings.size());
    std::abort();
  }
  const int nAtoms = static_cast<int>(mol.getNumAtoms());
  const int nBonds = static_cast<int>(mol.getNumBonds());
  for (size_t r = 0; r < aRings.size(); ++r) {
    if (aRings[r].size() != bRings[r].size()) {
      fprintf(stderr, "[oracle:%s-ringsize] ring %zu atoms=%zu bonds=%zu\n",
              tag, r, aRings[r].size(), bRings[r].size());
      std::abort();
    }
    for (int a : aRings[r]) {
      if (a < 0 || a >= nAtoms) {
        fprintf(stderr,
                "[oracle:%s-atomidx] ring %zu has atom index %d, mol has %d "
                "atoms\n",
                tag, r, a, nAtoms);
        std::abort();
      }
    }
    for (int b : bRings[r]) {
      if (b < 0 || b >= nBonds) {
        fprintf(stderr,
                "[oracle:%s-bondidx] ring %zu has bond index %d, mol has %d "
                "bonds\n",
                tag, r, b, nBonds);
        std::abort();
      }
    }
  }
  // Per-atom membership query must agree with the ring lists.
  for (int a = 0; a < nAtoms; ++a) {
    unsigned int cnt = 0;
    for (const auto &ring : aRings) {
      for (int x : ring) {
        if (x == a) {
          ++cnt;
        }
      }
    }
    if (ri->numAtomRings(a) != cnt) {
      fprintf(stderr,
              "[oracle:%s-membership] atom %d numAtomRings=%u but listed in "
              "%u rings\n",
              tag, a, ri->numAtomRings(a), cnt);
      std::abort();
    }
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  FuzzedDataProvider fdp(data, size);
  // Same bytes-to-API mapping as the reference harness: the whole input is the
  // pickle string.
  std::string serializedMolString = fdp.ConsumeRemainingBytesAsString();

  // Route 1 (new): depickle into a NON-empty molecule so that
  // _depickle/_addRingInfoFromPickle run with directMap == false, resolving
  // ring members through atom/bond bookmarks instead of raw indices.
  try {
    RDKit::RWMol pre;
    unsigned int nPre = 1 + static_cast<unsigned int>(size % 3);
    for (unsigned int i = 0; i < nPre; ++i) {
      pre.addAtom();
    }
    RDKit::MolPickler::molFromPickle(serializedMolString, &pre);
    RDKit::RingInfo *ri = pre.getRingInfo();
    if (ri && ri->isInitialized()) {
      (void)ri->numRings();
    }
  } catch (...) {
  }

  // Route 2 (anchor): the reference mapping into an empty molecule
  // (directMap == true), then check that the ring info is consistent.
  try {
    RDKit::ROMol result;
    RDKit::MolPickler::molFromPickle(serializedMolString, result);

    checkRingInfo(result, "direct");

    // Round trip: re-pickle and depickle; structure counts must be preserved.
    std::string again;
    RDKit::MolPickler::pickleMol(result, again);
    RDKit::ROMol round;
    RDKit::MolPickler::molFromPickle(again, round);
    if (round.getNumAtoms() != result.getNumAtoms() ||
        round.getNumBonds() != result.getNumBonds()) {
      fprintf(stderr,
              "[oracle:roundtrip-counts] atoms %u->%u bonds %u->%u\n",
              result.getNumAtoms(), round.getNumAtoms(), result.getNumBonds(),
              round.getNumBonds());
      std::abort();
    }
    checkRingInfo(round, "roundtrip");
  } catch (...) {
  }

  return 0;
}