#include <fuzzer/FuzzedDataProvider.h>

#include <memory>
#include <sstream>
#include <string>

#include <GraphMol/MolPickler.h>
#include <GraphMol/ROMol.h>
#include <GraphMol/RWMol.h>
#include <GraphMol/RingInfo.h>
#include <GraphMol/Atom.h>
#include <GraphMol/Bond.h>

// H4 variant / NEW ROUTE:
// Instead of handing the raw bytes straight to molFromPickle the way the
// reference harness and the earlier accepted harnesses do, this harness drives
// the SAME root cause through a DIFFERENT public entry point and a DIFFERENT
// call sequence:
//
//   1) We build a *non-empty* ROMol first (RWMol + addAtom/addBond), then
//      depickle INTO it via ROMol::ROMol(const std::string&) /
//      MolPickler::molFromPickle on an already-populated molecule. In that
//      state _depickle computes directMap == (getNumAtoms()==0) == false, so
//      _addRingInfoFromPickle takes the getAtomWithBookmark / getBondWithBookmark
//      path (sibling hypothesis H9) rather than the directMap==true path the PoC
//      exercised. This opens the bookmark-lookup route into the region.
//
//   2) Independently, we exercise the public RingInfo API directly
//      (initialize + addRing + atomRings/bondRings accessors) with index values
//      carved straight from the fuzz bytes — reaching RDKit::RingInfo::addRing
//      and its d_atomMembers/d_bondMembers resize+push_back along a route that
//      does NOT go through the pickler at all. This is a genuinely different
//      public entry point to the same faulting frame.
//
//   3) A metamorphic oracle: after pickle/depickle round-trip of a freshly
//      built molecule with ring info, the number of atom rings and bond rings
//      reported by the RingInfo must stay equal and preserved. Any correct
//      implementation must keep atomRings().size() == bondRings().size(); if a
//      fix merely suppresses the ASan symptom but leaves the structures
//      inconsistent we report it.

static void checkRingInfoConsistency(const RDKit::RingInfo *ri) {
  if (!ri || !ri->isInitialized()) {
    return;
  }
  // These are true for ANY correct RingInfo: the atom-ring and bond-ring
  // collections are maintained in lockstep by addRing.
  size_t na = ri->atomRings().size();
  size_t nb = ri->bondRings().size();
  if (na != nb) {
    fprintf(stderr,
            "[oracle:ringinfo-atom-bond-ring-count-mismatch] atomRings=%zu "
            "bondRings=%zu\n",
            na, nb);
    std::abort();
  }
  if (ri->numRings() != static_cast<unsigned int>(na)) {
    fprintf(stderr,
            "[oracle:ringinfo-numRings-mismatch] numRings=%u atomRings=%zu\n",
            ri->numRings(), na);
    std::abort();
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  FuzzedDataProvider fdp(data, size);

  // ---- ROUTE A -------------------------------------------------------------
  // Drive RingInfo::addRing directly (public API) with fuzz-carved indices.
  // This reaches the crash frame (RingInfo::addRing -> vector push_back growth)
  // through an entry point none of the accepted harnesses walk this way.
  {
    unsigned int nRings = fdp.ConsumeIntegralInRange<unsigned int>(0, 8);
    RDKit::RingInfo localRi;
    localRi.initialize();
    for (unsigned int r = 0; r < nRings; ++r) {
      unsigned int ringSize = fdp.ConsumeIntegralInRange<unsigned int>(0, 32);
      RDKit::INT_VECT atoms;
      RDKit::INT_VECT bonds;
      atoms.reserve(ringSize);
      bonds.reserve(ringSize);
      for (unsigned int j = 0; j < ringSize; ++j) {
        // Give libFuzzer the whole int range — do NOT clamp to safe values.
        atoms.push_back(fdp.ConsumeIntegral<int>());
        bonds.push_back(fdp.ConsumeIntegral<int>());
      }
      // addRing PRECONDITIONs size equality; keep them equal so we exercise
      // the body (the resize/push_back with unchecked indices) rather than
      // bail out of a precondition. Negative / oversized indices are the point.
      try {
        localRi.addRing(atoms, bonds);
      } catch (...) {
      }
    }
    checkRingInfoConsistency(&localRi);
  }

  // ---- ROUTE B -------------------------------------------------------------
  // Depickle the remaining fuzz bytes INTO a pre-populated molecule so that
  // directMap == false, steering _addRingInfoFromPickle down the bookmark
  // lookup path (getAtomWithBookmark / getBondWithBookmark) — the sibling
  // route the directMap==true PoC never touches.
  std::string serialized = fdp.ConsumeRemainingBytesAsString();

  try {
    RDKit::RWMol seed;
    unsigned int ai0 = seed.addAtom(new RDKit::Atom(6), false, true);
    unsigned int ai1 = seed.addAtom(new RDKit::Atom(6), false, true);
    unsigned int ai2 = seed.addAtom(new RDKit::Atom(6), false, true);
    seed.addBond(ai0, ai1, RDKit::Bond::SINGLE);
    seed.addBond(ai1, ai2, RDKit::Bond::SINGLE);

    // Depickle the fuzz bytes on top of the non-empty molecule.
    RDKit::MolPickler::molFromPickle(serialized, seed);

    const RDKit::RingInfo *ri = seed.getRingInfo();
    checkRingInfoConsistency(ri);
  } catch (...) {
  }

  // ---- ROUTE C (anchor + round-trip oracle) --------------------------------
  // Keep the PoC's bytes-to-API mapping: raw bytes straight into an empty
  // molecule via the public pickle entry (directMap==true path the PoC uses).
  // Then, if it decoded cleanly, exercise a pickle round-trip and assert the
  // RingInfo invariant survives — a check no sanitizer performs.
  try {
    RDKit::ROMol decoded(serialized);  // ROMol(const std::string&) -> molFromPickle
    const RDKit::RingInfo *ri = decoded.getRingInfo();
    checkRingInfoConsistency(ri);

    std::string repickled;
    RDKit::MolPickler::pickleMol(decoded, repickled);

    RDKit::ROMol decoded2(repickled);
    const RDKit::RingInfo *ri2 = decoded2.getRingInfo();
    checkRingInfoConsistency(ri2);

    if (decoded.getNumAtoms() != decoded2.getNumAtoms() ||
        decoded.getNumBonds() != decoded2.getNumBonds()) {
      fprintf(stderr,
              "[oracle:pickle-roundtrip-atom-bond-count-mismatch] a0=%u a1=%u "
              "b0=%u b1=%u\n",
              decoded.getNumAtoms(), decoded2.getNumAtoms(),
              decoded.getNumBonds(), decoded2.getNumBonds());
      std::abort();
    }
    if (ri && ri2 && ri->isInitialized() && ri2->isInitialized()) {
      if (ri->numRings() != ri2->numRings()) {
        fprintf(stderr,
                "[oracle:pickle-roundtrip-ringcount-mismatch] r0=%u r1=%u\n",
                ri->numRings(), ri2->numRings());
        std::abort();
      }
    }
  } catch (...) {
  }

  return 0;
}