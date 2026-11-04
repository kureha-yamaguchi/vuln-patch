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
#include <GraphMol/RWMol.h>
#include <GraphMol/ROMol.h>
#include <GraphMol/RingInfo.h>
#include <GraphMol/Atom.h>
#include <GraphMol/Bond.h>

using namespace RDKit;

// Build a small, VALID molecule with an explicit ring from fuzz bytes, then
// pickle it ourselves and depickle it back.  This drives _depickle /
// _addRingInfoFromPickle / RingInfo::addRing over WELL-FORMED data -- the path
// the raw-byte fuzzers never reach because they abort on a malformed header --
// and lets us assert a round-trip invariant that no sanitizer checks.
static void roundTripOracle(FuzzedDataProvider &fdp) {
  // Atom count in a safe range so we build a real molecule (not stream noise).
  unsigned int nAtoms = 3u + (fdp.ConsumeIntegralInRange<unsigned int>(0, 9));

  RWMol mol;
  for (unsigned int i = 0; i < nAtoms; ++i) {
    // Carbon atoms; keep it chemically trivial.
    mol.addAtom(new Atom(6), true, true);
  }

  // Chain bonds to keep the graph connected.
  for (unsigned int i = 1; i < nAtoms; ++i) {
    mol.addBond(i - 1, i, Bond::SINGLE);
  }
  // Close a ring between the first and last atoms so RingInfo has something
  // real to serialize.
  if (nAtoms >= 3) {
    mol.addBond(nAtoms - 1, 0, Bond::SINGLE);
  }

  // Populate ring info directly via the public RingInfo API so the pickle
  // carries an SSSR block (exercising _addRingInfoFromPickle on depickle).
  RingInfo *ri = mol.getRingInfo();
  if (!ri->isInitialized()) {
    ri->initialize();
  }
  if (nAtoms >= 3) {
    INT_VECT atomRing;
    INT_VECT bondRing;
    for (unsigned int i = 0; i < nAtoms; ++i) {
      atomRing.push_back(static_cast<int>(i));
    }
    // Bond indices as added above: 0..nAtoms-2 are the chain, nAtoms-1 is
    // the closure bond.
    for (unsigned int i = 0; i < nAtoms; ++i) {
      bondRing.push_back(static_cast<int>(i));
    }
    // Only add if the two vectors are consistent sizes (addRing precondition).
    if (atomRing.size() == bondRing.size()) {
      ri->addRing(atomRing, bondRing);
    }
  }

  unsigned int origAtoms = mol.getNumAtoms();
  unsigned int origBonds = mol.getNumBonds();
  unsigned int origRings = ri->numRings();

  // Pickle the valid molecule ourselves.
  std::string pkl;
  try {
    MolPickler::pickleMol(mol, pkl);
  } catch (...) {
    return;  // if the library won't pickle it, nothing to assert.
  }
  if (pkl.empty()) {
    return;
  }

  // Depickle it back through the public entry under analysis.
  ROMol rebuilt;
  try {
    MolPickler::molFromPickle(pkl, rebuilt);
  } catch (...) {
    // A correctly-pickled valid molecule should round-trip without throwing.
    fprintf(stderr,
            "[oracle:roundtrip-throw] valid pickle failed to depickle\n");
    std::abort();
  }

  // Invariant 1: atom and bond counts must survive the round trip.
  if (rebuilt.getNumAtoms() != origAtoms) {
    fprintf(stderr,
            "[oracle:atom-count] pickle->depickle changed atom count %u -> %u\n",
            origAtoms, rebuilt.getNumAtoms());
    std::abort();
  }
  if (rebuilt.getNumBonds() != origBonds) {
    fprintf(stderr,
            "[oracle:bond-count] pickle->depickle changed bond count %u -> %u\n",
            origBonds, rebuilt.getNumBonds());
    std::abort();
  }

  // Invariant 2: ring count must survive if we embedded one.  RingInfo may be
  // re-derived, so only flag an outright loss of all rings when we had some.
  RingInfo *rri = rebuilt.getRingInfo();
  if (rri && rri->isInitialized() && origRings > 0) {
    if (rri->numRings() == 0) {
      fprintf(stderr,
              "[oracle:ring-loss] round trip dropped all %u ring(s)\n",
              origRings);
      std::abort();
    }
  }

  // Invariant 3: idempotent re-pickle of the depickled molecule should yield a
  // molecule with identical counts (stability of the format under re-encode).
  std::string pkl2;
  try {
    MolPickler::pickleMol(rebuilt, pkl2);
  } catch (...) {
    return;
  }
  if (!pkl2.empty()) {
    ROMol rebuilt2;
    try {
      MolPickler::molFromPickle(pkl2, rebuilt2);
    } catch (...) {
      fprintf(stderr,
              "[oracle:repickle-throw] re-pickled molecule failed to depickle\n");
      std::abort();
    }
    if (rebuilt2.getNumAtoms() != origAtoms ||
        rebuilt2.getNumBonds() != origBonds) {
      fprintf(stderr,
              "[oracle:repickle-count] second round trip diverged: "
              "atoms %u->%u bonds %u->%u\n",
              origAtoms, rebuilt2.getNumAtoms(), origBonds,
              rebuilt2.getNumBonds());
      std::abort();
    }
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  FuzzedDataProvider fdp(data, size);

  // Route A (new): construct a VALID molecule with ring info from a few carved
  // bytes, pickle it, and round-trip it -- exercising _depickle /
  // _addRingInfoFromPickle / RingInfo::addRing over well-formed data with a
  // metamorphic oracle that no sanitizer performs.
  try {
    roundTripOracle(fdp);
  } catch (...) {
    // defensive: never let a library exception escape the harness.
  }

  // Route B (anchor): feed the remaining raw bytes straight into molFromPickle
  // exactly as the reference harness maps them, so the recorded PoC and its
  // mutations still exercise the malformed-stream paths in _depickle.
  std::string serialized = fdp.ConsumeRemainingBytesAsString();
  try {
    ROMol result;
    MolPickler::molFromPickle(serialized, result);
  } catch (...) {
  }

  return 0;
}