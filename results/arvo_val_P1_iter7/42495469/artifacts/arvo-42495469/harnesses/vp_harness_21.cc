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
#include <GraphMol/Bond.h>

// ---------------------------------------------------------------------------
// H4 variant harness.
//
// New route into the region: rather than only replaying the pickle through
// molFromPickle (which re-finds the known __annotate_contiguous_container
// crash via _addRingInfoFromPickle -> RingInfo::addRing), we also build a
// real molecule in-harness, initialise its RingInfo, and feed carved,
// *unvalidated* ring atom/bond index vectors straight into the public
// RingInfo::addRing API.
//
// This exercises RingInfo::addRing (and its internal push_back / resize path)
// along a route no accepted harness walks: the public addRing entry on a
// mol-owned RingInfo, with indices carved directly from the fuzz bytes and
// NOT clamped to the molecule's atom/bond counts.  That is precisely the
// unchecked-index assumption the root-cause statement names, reached without
// going through the pickle stream at all.
//
// We also add a metamorphic oracle on RingInfo: after addRing succeeds, the
// reported ring must be retrievable and consistent (atomRings()[k] must equal
// what we inserted, and numRings() must have grown by exactly one). Any
// correct implementation preserves this; a fix that silently drops / mangles
// out-of-range rings would be caught here even when no sanitizer fires.
// ---------------------------------------------------------------------------

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  FuzzedDataProvider fdp(data, size);

  // ---- Route A: direct public RingInfo::addRing with carved indices -------
  // Build a small molecule so RingInfo belongs to a real mol (matching the
  // crash-site ownership: mol->getRingInfo()).
  try {
    RDKit::RWMol mol;

    unsigned int nAtoms = (fdp.ConsumeIntegralInRange<unsigned int>(0, 8));
    for (unsigned int a = 0; a < nAtoms; ++a) {
      mol.addAtom(new RDKit::Atom(6), true, true);
    }
    // chain bonds so there are some bonds too
    for (unsigned int a = 1; a < nAtoms; ++a) {
      mol.addBond(a - 1, a, RDKit::Bond::SINGLE);
    }

    RDKit::RingInfo *ri = mol.getRingInfo();
    if (ri && !ri->isInitialized()) {
      ri->initialize();
    }

    if (ri && ri->isInitialized()) {
      // Carve a ring of unvalidated indices directly from fuzz bytes.
      unsigned int ringSize = fdp.ConsumeIntegralInRange<unsigned int>(0, 32);

      RDKit::INT_VECT atoms;
      RDKit::INT_VECT bonds;
      atoms.reserve(ringSize);
      bonds.reserve(ringSize);
      for (unsigned int j = 0; j < ringSize; ++j) {
        // deliberately unclamped: full int range from the stream
        atoms.push_back(fdp.ConsumeIntegral<int>());
      }
      for (unsigned int j = 0; j < ringSize; ++j) {
        bonds.push_back(fdp.ConsumeIntegral<int>());
      }

      // addRing's PRECONDITION requires equal sizes; honour that so we reach
      // the index/resize/push_back body (the actual crash region) rather than
      // tripping the precondition. Sizes are equal by construction above.
      if (atoms.size() == bonds.size()) {
        unsigned int before = ri->numRings();
        unsigned int ret = ri->addRing(atoms, bonds);

        // Metamorphic / consistency oracle on the public RingInfo API.
        unsigned int after = ri->numRings();
        if (after != before + 1) {
          fprintf(stderr,
                  "[oracle:ringcount] numRings grew by %u, expected 1\n",
                  after - before);
          std::abort();
        }
        if (ret != after) {
          fprintf(stderr,
                  "[oracle:ringret] addRing returned %u, numRings()=%u\n",
                  ret, after);
          std::abort();
        }
        // The last stored atom ring must match exactly what we inserted.
        const RDKit::VECT_INT_VECT &ar = ri->atomRings();
        const RDKit::VECT_INT_VECT &br = ri->bondRings();
        if (ar.size() != after || br.size() != after) {
          fprintf(stderr,
                  "[oracle:ringvec] atomRings/bondRings size disagrees with "
                  "numRings (%zu/%zu vs %u)\n",
                  ar.size(), br.size(), after);
          std::abort();
        }
        if (!ar.empty()) {
          const RDKit::INT_VECT &last = ar.back();
          if (last.size() != atoms.size()) {
            fprintf(stderr,
                    "[oracle:ringlen] stored ring length %zu != inserted %zu\n",
                    last.size(), atoms.size());
            std::abort();
          }
          for (size_t k = 0; k < last.size(); ++k) {
            if (last[k] != atoms[k]) {
              fprintf(stderr,
                      "[oracle:ringval] stored ring atom %zu = %d, inserted "
                      "%d\n",
                      k, last[k], atoms[k]);
              std::abort();
            }
          }
        }
      }
    }
  } catch (const std::exception &) {
    // Library-rejected input: fine, not a finding.
  } catch (...) {
  }

  // ---- Route B (anchor): drive remaining bytes through molFromPickle ------
  // Keep the PoC's bytes-to-API mapping so the seeded PoC still reaches the
  // original pickle path; the fuzzer mutates version/numAtoms/ring fields.
  {
    std::string serializedMolString = fdp.ConsumeRemainingBytesAsString();
    try {
      RDKit::ROMol result;
      RDKit::MolPickler::molFromPickle(serializedMolString, result);
    } catch (...) {
    }
  }

  return 0;
}