#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <sstream>
#include <string>
#include <vector>

#include <GraphMol/MolPickler.h>
#include <GraphMol/ROMol.h>
#include <GraphMol/RWMol.h>
#include <GraphMol/RingInfo.h>

using namespace RDKit;

// Little-endian append helper.
static void put32(std::string &s, int32_t v) {
  unsigned char b[4];
  std::memcpy(b, &v, 4);
  s.append(reinterpret_cast<char *>(b), 4);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // ---------------------------------------------------------------
  // Route 1 (anchor): drive the fuzzer-controlled bytes straight into
  // molFromPickle exactly the way the reference harness does, so the
  // recorded PoC remains a valid seed. The PoC already encodes the
  // ring-info path; mutations vary ringSize / atom indices feeding
  // RingInfo::addRing via _addRingInfoFromPickle.
  // ---------------------------------------------------------------
  {
    std::string serialized(reinterpret_cast<const char *>(data), size);
    try {
      ROMol result;
      MolPickler::molFromPickle(serialized, result);
    } catch (...) {
      // library throws on malformed pickles; swallow as the project does.
    }
  }

  // ---------------------------------------------------------------
  // Route 2 (NEW): reach RingInfo::addRing / preallocate directly.
  //
  // This is H2's exact faulting frame, reached through the public
  // RWMol + RingInfo API rather than only through the pickle reader.
  // We carve ring atom/bond index values from the fuzz bytes and hand
  // them, UNCLAMPED, to addRing -- an index far beyond getNumAtoms()
  // forces a large d_atomMembers resize + push_back, i.e. the same
  // __swap_out_circular_buffer annotation path, but entered along a
  // route no existing harness takes (RingInfo::preallocate /
  // RingInfo::addRing called directly).
  // ---------------------------------------------------------------
  if (size >= 8) {
    // Carve a small ring-size and per-element indices from the tail.
    const uint8_t *p = data;
    size_t n = size;

    // Build a tiny molecule with a few atoms so getNumAtoms() is small
    // and the carved indices can legitimately exceed it.
    try {
      RWMol mol;
      unsigned int nAtoms = (p[0] % 4) + 1;  // 1..4 real atoms
      for (unsigned int i = 0; i < nAtoms; ++i) {
        mol.addAtom(new Atom(6), false, true);
      }

      RingInfo *ri = mol.getRingInfo();
      if (!ri->isInitialized()) {
        ri->initialize();
      }

      // Mirror _addRingInfoFromPickle: preallocate on the mol's real
      // counts, then feed rings whose indices may far exceed them.
      ri->preallocate(mol.getNumAtoms(), mol.getNumBonds());

      // ringSize carved from byte 1 (bounded only so we don't loop
      // forever; the index VALUES below are left fully attacker-chosen).
      unsigned int ringSize = (p[1] % 8) + 1;

      size_t need = 2 + static_cast<size_t>(ringSize) * 2 * 4;
      if (n >= need) {
        INT_VECT atoms(ringSize);
        INT_VECT bonds(ringSize);
        size_t off = 2;
        for (unsigned int j = 0; j < ringSize; ++j) {
          int32_t v;
          std::memcpy(&v, p + off, 4);
          off += 4;
          atoms[j] = v;  // unclamped -- may be huge/negative
        }
        for (unsigned int j = 0; j < ringSize; ++j) {
          int32_t v;
          std::memcpy(&v, p + off, 4);
          off += 4;
          bonds[j] = v;  // unclamped
        }

        size_t ringsBefore = ri->atomRings().size();

        // The faulting frame: addRing resizes/push_backs on unchecked
        // indices. On the vulnerable build this corrupts the vector
        // annotation exactly as the PoC does, but via a distinct route.
        ri->addRing(atoms, bonds);

        // -----------------------------------------------------------
        // Metamorphic / invariant oracle: addRing's own POSTCONDITION
        // (compiled out under NDEBUG) states atomRings and bondRings
        // stay in lockstep, and each call must add exactly one ring.
        // Any correct implementation preserves this regardless of the
        // index values. Report a divergence a sanitizer would miss.
        // -----------------------------------------------------------
        if (ri->atomRings().size() != ri->bondRings().size()) {
          fprintf(stderr,
                  "[oracle:ringinfo-len-mismatch] atomRings=%zu bondRings=%zu\n",
                  ri->atomRings().size(), ri->bondRings().size());
          std::abort();
        }
        if (ri->atomRings().size() != ringsBefore + 1) {
          fprintf(stderr,
                  "[oracle:ringinfo-count] before=%zu after=%zu (expected +1)\n",
                  ringsBefore, ri->atomRings().size());
          std::abort();
        }
      }
    } catch (...) {
      // addRing may throw (e.g. precondition in debug builds); not a finding.
      return 0;
    }
  }

  return 0;
}