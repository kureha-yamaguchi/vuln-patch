#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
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

// H4 variant / new-route harness.
//
// Instead of only feeding the raw pickle bytes through molFromPickle (the
// anchored, already-covered route), this harness FIRST builds a real ROMol from
// carved fuzz bytes, round-trips it through MolPickler::pickleMol /
// MolPickler::molFromPickle (a serialize-then-deserialize path), and then
// exercises the public RingInfo API directly -- RingInfo::addRing with indices
// carved from the fuzz stream.  RingInfo::addRing is the innermost crash frame
// that *no accepted harness reaches*; here we reach it through the public
// ROMol::getRingInfo()->addRing() entry point, driving the exact
// unchecked-index / size assumption of the root cause from a different route.
//
// A metamorphic oracle is added on top: for any ring successfully added, the
// RingInfo bookkeeping must be self-consistent
// (numRings == atomRings().size() == bondRings().size()).  Any correct
// implementation must preserve this; a fix that merely suppressed the ASan
// symptom without restoring consistency is caught here.

static uint32_t rd_u32(const uint8_t *&p, const uint8_t *end) {
  uint32_t v = 0;
  for (int i = 0; i < 4 && p < end; ++i) {
    v |= static_cast<uint32_t>(*p++) << (8 * i);
  }
  return v;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 8) {
    return 0;
  }

  const uint8_t *p = data;
  const uint8_t *end = data + size;

  // Carve the controlling fields explicitly from the front of the input so the
  // fuzzer can steer them over the whole range.
  uint32_t rawNumAtoms = rd_u32(p, end);
  uint32_t rawNumRings = rd_u32(p, end);

  // Clamp only the *construction* sizes so the harness itself stays fast and
  // doesn't OOM; the ring INDEX values below are left completely unconstrained
  // (that is the field the root cause abuses).
  unsigned int numAtoms = rawNumAtoms % 64u;      // 0..63
  unsigned int numRings = (rawNumRings % 16u);    // 0..15

  // ---- Route A: build a real molecule and round-trip it through the pickle
  //      API (public ROMol pickle string overloads).  This exercises
  //      MolPickler::pickleMol + molFromPickle on a *constructed* mol, a
  //      different call sequence than feeding raw bytes.
  try {
    RDKit::RWMol rw;
    for (unsigned int i = 0; i < numAtoms; ++i) {
      rw.addAtom(new RDKit::Atom(6), true, true);
    }
    // Add a few bonds from carved bytes.
    const uint8_t *bp = p;
    while (bp + 2 <= end && numAtoms >= 2) {
      unsigned int a = bp[0] % numAtoms;
      unsigned int b = bp[1] % numAtoms;
      bp += 2;
      if (a != b && !rw.getBondBetweenAtoms(a, b)) {
        rw.addBond(a, b, RDKit::Bond::SINGLE);
      }
      if ((bp - p) > 64) {
        break;
      }
    }

    std::string pkl;
    RDKit::MolPickler::pickleMol(static_cast<const RDKit::ROMol &>(rw), pkl);

    RDKit::ROMol restored;
    RDKit::MolPickler::molFromPickle(pkl, restored);

    // Metamorphic: a round-tripped molecule must keep its atom/bond counts.
    if (restored.getNumAtoms() != rw.getNumAtoms() ||
        restored.getNumBonds() != rw.getNumBonds()) {
      fprintf(stderr,
              "[oracle:pickle-roundtrip] atom/bond count changed: "
              "%u/%u -> %u/%u\n",
              rw.getNumAtoms(), rw.getNumBonds(), restored.getNumAtoms(),
              restored.getNumBonds());
      std::abort();
    }

    // ---- Route B: drive RingInfo::addRing directly through the public
    //      getRingInfo() handle, with INDEX values carved straight from the
    //      fuzz stream (the exact unchecked-index assumption of the root
    //      cause), on a mol that actually exists.
    RDKit::RingInfo *ri = rw.getRingInfo();
    if (!ri->isInitialized()) {
      ri->initialize();
    }

    const uint8_t *rp = p;
    for (unsigned int r = 0; r < numRings && rp + 1 <= end; ++r) {
      unsigned int ringSize = (static_cast<unsigned int>(*rp++) % 12u);
      RDKit::INT_VECT atoms;
      RDKit::INT_VECT bonds;
      atoms.reserve(ringSize);
      bonds.reserve(ringSize);
      for (unsigned int k = 0; k < ringSize; ++k) {
        int ai = 0, bi = 0;
        if (rp < end) ai = static_cast<int8_t>(*rp++);
        if (rp < end) bi = static_cast<int8_t>(*rp++);
        atoms.push_back(ai);
        bonds.push_back(bi);
      }
      // addRing has PRECONDITION(atomIndices.size()==bondIndices.size()); we
      // keep them equal (built in lockstep) so we exercise the body, not the
      // precondition.  Indices themselves are unconstrained -> the sibling
      // path into d_atomMembers/d_bondMembers resize + push_back.
      size_t before = ri->numRings();
      ri->addRing(atoms, bonds);

      // Metamorphic / consistency oracle on RingInfo bookkeeping.
      if (ri->numRings() != before + 1) {
        fprintf(stderr,
                "[oracle:ringinfo-count] numRings did not increment by one "
                "(%zu -> %u)\n",
                before, ri->numRings());
        std::abort();
      }
      if (ri->atomRings().size() != ri->numRings() ||
          ri->bondRings().size() != ri->numRings()) {
        fprintf(stderr,
                "[oracle:ringinfo-consistency] atomRings/bondRings size "
                "disagrees with numRings: %zu/%zu vs %u\n",
                ri->atomRings().size(), ri->bondRings().size(),
                ri->numRings());
        std::abort();
      }
    }
  } catch (...) {
    // Library-rejected input; nothing to assert.
  }

  // ---- Route C: also feed the raw tail bytes through the direct
  //      string->molFromPickle path (anchors the PoC's own dialect so the
  //      recorded seed remains valid for the version/numAtoms fields).
  try {
    std::string serialized(reinterpret_cast<const char *>(data), size);
    RDKit::ROMol direct;
    RDKit::MolPickler::molFromPickle(serialized, direct);
  } catch (...) {
  }

  return 0;
}