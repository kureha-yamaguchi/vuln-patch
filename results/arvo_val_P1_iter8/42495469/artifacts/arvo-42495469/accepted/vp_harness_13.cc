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
#include <GraphMol/RWMol.h>

// NEW ROUTE:
//   The accepted harnesses call MolPickler::molFromPickle(string, ROMol&).
//   This harness opens a different public entry point into the same depickle
//   region: the ROMol(const std::string &pickle) constructor (which itself
//   drives molFromPickle -> _depickle -> _addRingInfoFromPickle -> addRing),
//   and then re-pickles the result with MolPickler::pickleMol and feeds the
//   re-serialized bytes back through a second ROMol construction.
//
//   The controlling fields that select the faulting branch
//   (endian id, version tags, numAtoms>255 => int32_t T, BEGINSSSR ring path,
//   numRings/ringSize/indices) all come straight from the fuzz bytes: we pass
//   (data,size) to the pickle constructor exactly as the reference harness
//   passes its string to molFromPickle, with no re-encoding. The recorded PoC
//   therefore remains a valid seed and the fuzzer can mutate the ring
//   count/size/index fields across their full range.
//
//   METAMORPHIC ORACLE: if a molecule depickles successfully, re-pickling it
//   and depickling again must preserve atom and bond counts. A mismatch means
//   the pickle round-trip disagrees with itself on the molecule's size, which
//   is exactly the kind of count/index corruption the root cause produces but
//   which no sanitizer flags when it does not happen to trip the vector
//   annotation.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  FuzzedDataProvider fdp(data, size);

  std::string serializedMolString = fdp.ConsumeRemainingBytesAsString();

  // --- Route A: public ROMol pickle constructor (distinct entry point) ---
  std::unique_ptr<RDKit::ROMol> mol;
  try {
    mol.reset(new RDKit::ROMol(serializedMolString));
  } catch (...) {
    return 0;
  }

  if (!mol) {
    return 0;
  }

  unsigned int nAtoms0 = 0;
  unsigned int nBonds0 = 0;
  try {
    nAtoms0 = mol->getNumAtoms();
    nBonds0 = mol->getNumBonds();
  } catch (...) {
    return 0;
  }

  // --- Route B: re-pickle and re-depickle for a metamorphic round-trip ---
  std::string repickled;
  try {
    RDKit::MolPickler::pickleMol(*mol, repickled);
  } catch (...) {
    return 0;
  }

  std::unique_ptr<RDKit::ROMol> mol2;
  try {
    mol2.reset(new RDKit::ROMol());
    RDKit::MolPickler::molFromPickle(repickled, *mol2);
  } catch (...) {
    return 0;
  }

  if (!mol2) {
    return 0;
  }

  unsigned int nAtoms1 = 0;
  unsigned int nBonds1 = 0;
  try {
    nAtoms1 = mol2->getNumAtoms();
    nBonds1 = mol2->getNumBonds();
  } catch (...) {
    return 0;
  }

  if (nAtoms1 != nAtoms0 || nBonds1 != nBonds0) {
    fprintf(stderr,
            "[oracle:pickle-roundtrip] atom/bond count changed across "
            "pickle round-trip: atoms %u->%u bonds %u->%u\n",
            nAtoms0, nAtoms1, nBonds0, nBonds1);
    std::abort();
  }

  return 0;
}