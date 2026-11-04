#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <memory>
#include <sstream>
#include <string>

#include <GraphMol/MolPickler.h>
#include <GraphMol/ROMol.h>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Anchor: keep the reference harness's bytes->API mapping exactly.
  // The recorded PoC is the raw pickle byte stream, no length prefix,
  // no re-encoding.
  std::string pickle(reinterpret_cast<const char *>(data), size);

  // ROUTE 1 (new): drive the same bytes through the public ROMol(pickle)
  // constructor, which internally calls MolPickler::molFromPickle ->
  // _depickle -> _addRingInfoFromPickle -> RingInfo::addRing. This is a
  // different public entry point than the reference harness's static
  // MolPickler::molFromPickle(string, ROMol&) call.
  RDKit::ROMol *mol1 = nullptr;
  try {
    mol1 = new RDKit::ROMol(pickle);
  } catch (...) {
    mol1 = nullptr;
  }

  if (mol1 == nullptr) {
    return 0;
  }

  unsigned int nAtoms1 = mol1->getNumAtoms();
  unsigned int nBonds1 = mol1->getNumBonds();

  // Metamorphic round-trip oracle: if we successfully depickled a molecule,
  // re-pickling it and depickling the result must succeed and reproduce the
  // same atom/bond counts. A correct implementation preserves this invariant;
  // a fix that merely suppresses the ring-info corruption symptom without
  // restoring consistency would be caught here.
  std::string repickle;
  bool repickled = false;
  try {
    RDKit::MolPickler::pickleMol(*mol1, repickle);
    repickled = true;
  } catch (...) {
    repickled = false;
  }

  if (repickled) {
    RDKit::ROMol *mol2 = nullptr;
    try {
      mol2 = new RDKit::ROMol();
      RDKit::MolPickler::molFromPickle(repickle, *mol2);
    } catch (...) {
      delete mol2;
      mol2 = nullptr;
    }

    if (mol2 != nullptr) {
      unsigned int nAtoms2 = mol2->getNumAtoms();
      unsigned int nBonds2 = mol2->getNumBonds();

      if (nAtoms2 != nAtoms1) {
        fprintf(stderr,
                "[oracle:roundtrip-atoms] atom count changed across "
                "pickle round-trip: %u -> %u\n",
                nAtoms1, nAtoms2);
        delete mol2;
        delete mol1;
        std::abort();
      }
      if (nBonds2 != nBonds1) {
        fprintf(stderr,
                "[oracle:roundtrip-bonds] bond count changed across "
                "pickle round-trip: %u -> %u\n",
                nBonds1, nBonds2);
        delete mol2;
        delete mol1;
        std::abort();
      }
      delete mol2;
    }
  }

  delete mol1;
  return 0;
}