#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <fuzzer/FuzzedDataProvider.h>
#include <memory>
#include <sstream>
#include <string>

#include <GraphMol/MolPickler.h>
#include <GraphMol/ROMol.h>
#include <GraphMol/RingInfo.h>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  FuzzedDataProvider fdp(data, size);

  // Keep the reference harness's bytes->API mapping: whole remaining buffer
  // becomes the pickle string, no length prefix, no re-encoding. This makes the
  // recorded PoC a valid seed for the anchored path.
  std::string pickle = fdp.ConsumeRemainingBytesAsString();

  // ---- NEW ROUTE IN ----
  // Reach MolPickler::molFromPickle (and thus _depickle ->
  // _addRingInfoFromPickle -> RingInfo::addRing) through the public
  // ROMol(const std::string &pickle) constructor, which no accepted harness
  // drives. ROMol::ROMol -> MolPickler::molFromPickle. This is the same root
  // region via a distinct public entry point.
  std::unique_ptr<RDKit::ROMol> mol;
  try {
    mol.reset(new RDKit::ROMol(pickle));
  } catch (...) {
    // The pickle was rejected by the library; nothing more to check safely.
    return 0;
  }

  if (!mol) {
    return 0;
  }

  // Drive the successfully depickled molecule through the ring-info accessors
  // that read the data addRing() populated. This exercises consumption of the
  // ring state produced on the crash path.
  const RDKit::RingInfo *ri = nullptr;
  try {
    ri = mol->getRingInfo();
  } catch (...) {
    ri = nullptr;
  }

  unsigned int numAtoms = mol->getNumAtoms();
  unsigned int numBonds = mol->getNumBonds();

  if (ri && ri->isInitialized()) {
    // Metamorphic / consistency oracle on ring bookkeeping: for any correct
    // implementation the number of atom-rings and bond-rings must agree (this
    // is the POSTCONDITION inside addRing, true of every valid state), and
    // every stored ring index must be in range for the molecule.
    unsigned int nAtomRings = ri->numRings();

    const RDKit::VECT_INT_VECT &atomRings = ri->atomRings();
    const RDKit::VECT_INT_VECT &bondRings = ri->bondRings();

    if (atomRings.size() != bondRings.size()) {
      fprintf(stderr,
              "[oracle:ringcount] atomRings.size()=%zu != bondRings.size()=%zu\n",
              atomRings.size(), bondRings.size());
      std::abort();
    }

    if (atomRings.size() != static_cast<size_t>(nAtomRings)) {
      fprintf(stderr,
              "[oracle:numrings] numRings()=%u != atomRings.size()=%zu\n",
              nAtomRings, atomRings.size());
      std::abort();
    }

    for (const auto &ring : atomRings) {
      if (ring.size() != 0 && ring.size() != ring.size()) {
        // unreachable, keeps the loop honest
      }
      for (int a : ring) {
        if (a < 0 || static_cast<unsigned int>(a) >= numAtoms) {
          fprintf(stderr,
                  "[oracle:atomidx] ring atom index %d out of range (numAtoms=%u)\n",
                  a, numAtoms);
          std::abort();
        }
      }
    }

    for (const auto &ring : bondRings) {
      for (int b : ring) {
        if (b < 0 || static_cast<unsigned int>(b) >= numBonds) {
          fprintf(stderr,
                  "[oracle:bondidx] ring bond index %d out of range (numBonds=%u)\n",
                  b, numBonds);
          std::abort();
        }
      }
    }
  }

  // Round-trip oracle: re-pickle the molecule and depickle again through the
  // public MolPickler API. This re-enters _addRingInfoFromPickle -> addRing on
  // a well-formed stream, and the atom/bond/ring counts must be preserved by
  // any correct implementation.
  try {
    std::string repickled;
    RDKit::MolPickler::pickleMol(*mol, repickled);

    RDKit::ROMol roundTrip;
    RDKit::MolPickler::molFromPickle(repickled, roundTrip);

    if (roundTrip.getNumAtoms() != numAtoms) {
      fprintf(stderr,
              "[oracle:rt_atoms] round-trip numAtoms %u != original %u\n",
              roundTrip.getNumAtoms(), numAtoms);
      std::abort();
    }
    if (roundTrip.getNumBonds() != numBonds) {
      fprintf(stderr,
              "[oracle:rt_bonds] round-trip numBonds %u != original %u\n",
              roundTrip.getNumBonds(), numBonds);
      std::abort();
    }
  } catch (...) {
    // Re-pickling or re-depickling threw; not an oracle violation.
  }

  return 0;
}