#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <fuzzer/FuzzedDataProvider.h>
#include <memory>
#include <sstream>
#include <string>
#include <vector>

#include <GraphMol/MolPickler.h>
#include <GraphMol/ROMol.h>
#include <GraphMol/RingInfo.h>

// H4: public molFromPickle entry. We anchor on the PoC bytes-to-API mapping
// (raw bytes -> std::string -> molFromPickle), then diverge by:
//   1) re-pickling the depickled molecule and re-depickling it, and
//   2) asserting ring-info invariants that any correct implementation must
//      preserve across a pickle round-trip.
// This drives _addRingInfoFromPickle / addRing on LIBRARY-produced bytes
// (valid, well-formed), a route the generic harness never walks, and the
// oracle catches a fix that silently corrupts ring data instead of crashing.

static void checkRingInfoConsistency(RDKit::ROMol &mol) {
  RDKit::RingInfo *ri = mol.getRingInfo();
  if (!ri || !ri->isInitialized()) {
    return;
  }

  unsigned int nr = ri->numRings();
  const auto &atomRings = ri->atomRings();
  const auto &bondRings = ri->bondRings();

  // Invariant 1: the reported ring count must agree with the stored vectors.
  if (atomRings.size() != static_cast<size_t>(nr) ||
      bondRings.size() != static_cast<size_t>(nr)) {
    fprintf(stderr,
            "[oracle:ringcount] numRings=%u atomRings=%zu bondRings=%zu\n", nr,
            atomRings.size(), bondRings.size());
    std::abort();
  }

  unsigned int numAtoms = mol.getNumAtoms();
  unsigned int numBonds = mol.getNumBonds();

  for (size_t r = 0; r < atomRings.size(); ++r) {
    // Invariant 2: each ring's atom and bond index lists have equal length.
    if (atomRings[r].size() != bondRings[r].size()) {
      fprintf(stderr,
              "[oracle:ringlen] ring %zu atoms=%zu bonds=%zu\n", r,
              atomRings[r].size(), bondRings[r].size());
      std::abort();
    }
    // Invariant 3: every atom index in a ring refers to a real atom.
    for (int ai : atomRings[r]) {
      if (ai < 0 || static_cast<unsigned int>(ai) >= numAtoms) {
        fprintf(stderr,
                "[oracle:ringatom] ring %zu atom index %d out of range (n=%u)\n",
                r, ai, numAtoms);
        std::abort();
      }
    }
    // Invariant 4: every bond index in a ring refers to a real bond.
    for (int bi : bondRings[r]) {
      if (bi < 0 || static_cast<unsigned int>(bi) >= numBonds) {
        fprintf(stderr,
                "[oracle:ringbond] ring %zu bond index %d out of range (n=%u)\n",
                r, bi, numBonds);
        std::abort();
      }
    }
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  FuzzedDataProvider fdp(data, size);

  // Keep the PoC bytes-to-API mapping intact: raw remaining bytes as a string.
  std::string serializedMolString = fdp.ConsumeRemainingBytesAsString();

  // --- Anchor: the public entry point the PoC was shaped for. ---
  RDKit::ROMol firstMol;
  bool firstOk = false;
  try {
    RDKit::MolPickler::molFromPickle(serializedMolString, firstMol);
    firstOk = true;
  } catch (...) {
    firstOk = false;
  }

  if (!firstOk) {
    // Input the library rejected: nothing well-formed to round-trip.
    return 0;
  }

  // Validate the directly-depickled molecule's ring info.
  try {
    checkRingInfoConsistency(firstMol);
  } catch (...) {
    // Accessors can legitimately throw on degenerate state; ignore.
  }

  // --- New route: round-trip through pickleMol -> molFromPickle. ---
  // pickleMol produces well-formed, library-authored bytes, so the second
  // molFromPickle drives _addRingInfoFromPickle / addRing along a path that
  // the generic PoC-fuzzing harness does not exercise (valid ring sections
  // re-serialized from an in-memory molecule).
  std::string repickled;
  bool pickled = false;
  try {
    RDKit::MolPickler::pickleMol(firstMol, repickled);
    pickled = true;
  } catch (...) {
    pickled = false;
  }

  if (!pickled || repickled.empty()) {
    return 0;
  }

  RDKit::ROMol secondMol;
  bool secondOk = false;
  try {
    RDKit::MolPickler::molFromPickle(repickled, secondMol);
    secondOk = true;
  } catch (...) {
    secondOk = false;
  }

  if (!secondOk) {
    // A molecule the library itself pickled should depickle again.
    // This is a relation true of any correct implementation.
    fprintf(stderr,
            "[oracle:roundtrip] library-pickled molecule failed to depickle\n");
    std::abort();
  }

  // Invariant 5: atom/bond counts must survive a pickle round-trip exactly.
  if (firstMol.getNumAtoms() != secondMol.getNumAtoms() ||
      firstMol.getNumBonds() != secondMol.getNumBonds()) {
    fprintf(stderr,
            "[oracle:counts] round-trip changed sizes: atoms %u->%u bonds %u->%u\n",
            firstMol.getNumAtoms(), secondMol.getNumAtoms(),
            firstMol.getNumBonds(), secondMol.getNumBonds());
    std::abort();
  }

  // Validate the re-depickled molecule's ring info as well.
  try {
    checkRingInfoConsistency(secondMol);
  } catch (...) {
  }

  // Invariant 6: ring count must be stable across the round-trip when both
  // ring-info structures are initialized.
  try {
    RDKit::RingInfo *ri1 = firstMol.getRingInfo();
    RDKit::RingInfo *ri2 = secondMol.getRingInfo();
    if (ri1 && ri2 && ri1->isInitialized() && ri2->isInitialized()) {
      if (ri1->numRings() != ri2->numRings()) {
        fprintf(stderr,
                "[oracle:roundtripRings] ring count changed %u -> %u\n",
                ri1->numRings(), ri2->numRings());
        std::abort();
      }
    }
  } catch (...) {
  }

  return 0;
}