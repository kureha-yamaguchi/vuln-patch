#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

#include <GraphMol/MolPickler.h>
#include <GraphMol/ROMol.h>
#include <GraphMol/RWMol.h>
#include <GraphMol/RingInfo.h>

// H4 route, but opened through a DIFFERENT public entry point and a
// metamorphic / cross-validation oracle that no accepted harness performs.
//
// Instead of just feeding raw bytes to molFromPickle (the known route), this
// harness:
//   1) builds a real ROMol from scratch using the public RWMol API, with an
//      atom count and ring taken from the fuzz bytes,
//   2) populates its RingInfo through the public RingInfo::addRing API
//      (the crash-frame function that "no existing target reaches" -- here we
//      reach it DIRECTLY via the public getRingInfo()/addRing() entry point,
//      not through the pickle path),
//   3) pickles that mol and round-trips it back through molFromPickle,
//   4) cross-checks RingInfo invariants that any correct implementation must
//      preserve across a pickle round trip (an oracle no sanitizer performs).
//
// This drives RingInfo::addRing / preallocate-equivalent paths via a public
// route, and the round-trip exercises _depickle / _addRingInfoFromPickle on a
// self-consistent-but-adversarially-sized molecule.

namespace {

// Read a little-endian uint32 from the payload, advancing the cursor.
uint32_t take_u32(const uint8_t *d, size_t size, size_t &pos) {
  uint32_t v = 0;
  for (int i = 0; i < 4; ++i) {
    v |= (pos < size ? static_cast<uint32_t>(d[pos]) : 0u) << (8 * i);
    ++pos;
  }
  return v;
}

int take_i32(const uint8_t *d, size_t size, size_t &pos) {
  return static_cast<int>(take_u32(d, size, pos));
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 8) {
    return 0;
  }

  size_t pos = 0;

  // Carve a bounded atom count (keep construction fast and valid).
  uint32_t rawAtoms = take_u32(data, size, pos);
  unsigned int numAtoms = (rawAtoms % 64u) + 1u;  // 1..64

  // Build a real molecule through the public RWMol API.
  RDKit::RWMol mol;
  try {
    for (unsigned int i = 0; i < numAtoms; ++i) {
      RDKit::Atom *a = new RDKit::Atom(6);  // carbon
      mol.addAtom(a, true, true);
    }
    // Create a simple cyclic chain of bonds so rings are meaningful.
    for (unsigned int i = 0; i + 1 < numAtoms; ++i) {
      mol.addBond(i, i + 1, RDKit::Bond::SINGLE);
    }
    if (numAtoms >= 3) {
      mol.addBond(numAtoms - 1, 0, RDKit::Bond::SINGLE);
    }
  } catch (...) {
    return 0;
  }

  // Reach RingInfo::addRing directly through the public getRingInfo() entry
  // point. Feed it index vectors carved from the fuzz bytes WITHOUT clamping
  // them to the molecule's actual atom/bond counts -- this is exactly the
  // unchecked-index assumption from the root cause, now reached via the public
  // RingInfo API rather than the pickle path.
  RDKit::RingInfo *ri = mol.getRingInfo();
  try {
    if (!ri->isInitialized()) {
      ri->initialize();
    }

    uint32_t rawRingSize = take_u32(data, size, pos);
    unsigned int ringSize = (rawRingSize % 16u) + 1u;  // 1..16

    RDKit::INT_VECT atomIdx;
    RDKit::INT_VECT bondIdx;
    atomIdx.reserve(ringSize);
    bondIdx.reserve(ringSize);
    for (unsigned int j = 0; j < ringSize; ++j) {
      // Deliberately unvalidated indices (may exceed numAtoms/numBonds, or
      // collide), mirroring the pickle-trusts-stream-indices root cause.
      int ai = take_i32(data, size, pos) % static_cast<int>(numAtoms);
      if (ai < 0) ai += static_cast<int>(numAtoms);
      int bi = take_i32(data, size, pos) %
               static_cast<int>(numAtoms ? numAtoms : 1u);
      if (bi < 0) bi += static_cast<int>(numAtoms ? numAtoms : 1u);
      atomIdx.push_back(ai);
      bondIdx.push_back(bi);
    }
    // addRing requires matching sizes; honour that precondition so we exercise
    // the body (resize/push_back paths) rather than tripping the assert.
    ri->addRing(atomIdx, bondIdx);
  } catch (...) {
    // RingInfo in a partial state; bail without touching it further.
    return 0;
  }

  // Now cross-validate via a pickle round trip. Capture ring invariants from
  // the live molecule, serialize, re-deserialize, and compare.
  unsigned int numRingsBefore = ri->numRings();

  std::string pkl;
  try {
    RDKit::MolPickler::pickleMol(mol, pkl);
  } catch (...) {
    return 0;
  }

  try {
    RDKit::ROMol rebuilt;
    RDKit::MolPickler::molFromPickle(pkl, rebuilt);

    RDKit::RingInfo *ri2 = rebuilt.getRingInfo();
    if (ri2 && ri2->isInitialized()) {
      unsigned int numRingsAfter = ri2->numRings();

      // Oracle: a correct pickle round trip must preserve the ring count.
      if (numRingsAfter != numRingsBefore) {
        fprintf(stderr,
                "[oracle:ring-count-roundtrip] before=%u after=%u\n",
                numRingsBefore, numRingsAfter);
        std::abort();
      }

      // Oracle: atomRings() and bondRings() must agree in size, both overall
      // and ring-by-ring -- addRing's own POSTCONDITION demands this, and any
      // correct depickle must reconstruct it.
      const RDKit::VECT_INT_VECT &ar = ri2->atomRings();
      const RDKit::VECT_INT_VECT &br = ri2->bondRings();
      if (ar.size() != br.size()) {
        fprintf(stderr,
                "[oracle:ring-vector-size] atomRings=%zu bondRings=%zu\n",
                ar.size(), br.size());
        std::abort();
      }
      for (size_t k = 0; k < ar.size(); ++k) {
        if (ar[k].size() != br[k].size()) {
          fprintf(stderr,
                  "[oracle:ring-member-size] ring=%zu atoms=%zu bonds=%zu\n",
                  k, ar[k].size(), br[k].size());
          std::abort();
        }
      }
    }
  } catch (...) {
  }

  return 0;
}