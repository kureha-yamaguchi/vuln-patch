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
#include <GraphMol/RWMol.h>
#include <GraphMol/RingInfo.h>
#include <GraphMol/Atom.h>
#include <RDGeneral/types.h>

// H2: RDKit::RingInfo::addRing exercised directly through the public RingInfo
// API with fuzzer-controlled atom/bond index vectors, PLUS the anchored
// molFromPickle route so the recorded PoC still drives into the pickle depickle
// path. addRing trusts that its atomIndices/bondIndices contain valid,
// non-negative indices and equal sizes; it resizes d_atomMembers/d_bondMembers
// using those raw int values and copies the INT_VECTs, driving the same vector
// reallocation that the container-overflow annotation trips on.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  FuzzedDataProvider fdp(data, size);

  // ---- Route A: direct addRing with fuzzer-owned index vectors (H2). ----
  // Build a small molecule, then feed addRing crafted INT_VECTs whose contents
  // are taken straight from the fuzz bytes (no clamping to valid ranges).
  {
    // Carve how many atoms/bonds the molecule actually has (small, bounded).
    unsigned int nAtoms = fdp.ConsumeIntegralInRange<unsigned int>(0, 8);
    unsigned int nBonds = fdp.ConsumeIntegralInRange<unsigned int>(0, 8);

    try {
      RDKit::RWMol m;
      for (unsigned int i = 0; i < nAtoms; ++i) {
        m.addAtom(new RDKit::Atom(6), true, true);
      }
      for (unsigned int i = 0; i + 1 < nAtoms && i < nBonds; ++i) {
        m.addBond(i, i + 1, RDKit::Bond::SINGLE);
      }

      RDKit::RingInfo *ri = m.getRingInfo();
      if (!ri->isInitialized()) {
        ri->initialize();
      }

      // Number of rings to try to add.
      unsigned int numRings = fdp.ConsumeIntegralInRange<unsigned int>(0, 6);
      for (unsigned int r = 0; r < numRings; ++r) {
        // ringSize read as a raw value, mirroring the stream's ringSize field.
        int ringSize = fdp.ConsumeIntegralInRange<int>(0, 16);

        RDKit::INT_VECT atoms;
        RDKit::INT_VECT bonds;
        atoms.reserve(ringSize > 0 ? ringSize : 0);
        bonds.reserve(ringSize > 0 ? ringSize : 0);

        // atoms[j] / bonds[j] taken straight from fuzz bytes -- full int range,
        // including negatives and oversized values. This is exactly the
        // directMap==true write that _addRingInfoFromPickle performs.
        for (int j = 0; j < ringSize; ++j) {
          atoms.push_back(fdp.ConsumeIntegral<int>());
        }
        for (int j = 0; j < ringSize; ++j) {
          bonds.push_back(fdp.ConsumeIntegral<int>());
        }

        // addRing PRECONDITIONs atomIndices.size()==bondIndices.size(); both are
        // ringSize here, matching the pickle path. Negative/oversized indices
        // drive d_atomMembers/d_bondMembers resize + push_back.
        ri->addRing(atoms, bonds);
      }
    } catch (...) {
    }
  }

  // ---- Route B (anchor): keep the PoC's bytes-to-API mapping. ----
  // Remaining bytes replay the recorded pickle through the public entry point,
  // so the seeded PoC still reaches _addRingInfoFromPickle -> addRing.
  {
    std::string serializedMolString = fdp.ConsumeRemainingBytesAsString();
    try {
      RDKit::ROMol result;
      RDKit::MolPickler::molFromPickle(serializedMolString, result);

      // Light touch of the depickled ring info to exercise the resulting state.
      RDKit::RingInfo *ri = result.getRingInfo();
      if (ri && ri->isInitialized()) {
        volatile unsigned int n = ri->numRings();
        (void)n;
      }
    } catch (...) {
    }
  }

  return 0;
}