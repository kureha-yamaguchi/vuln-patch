#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

#include <GraphMol/MolPickler.h>
#include <GraphMol/RingInfo.h>
#include <GraphMol/ROMol.h>

// H1: _addRingInfoFromPickle, version >= 7000 branch.
//
// In the >=7000 branch, bonds[] entries come from
//   mol->getBondBetweenAtoms(atoms[j-1], atoms[j])->getIdx()
// with atom indices taken unchecked from the stream, and the returned
// Bond* is never NULL-checked. With ringSize==0 the code also writes
// bonds[ringSize-1] == bonds[-1], and a negative ringSize builds a huge
// INT_VECT. This harness synthesises a pickle container that drives the
// depickler into that version>=7000 ring-info branch, then splices fuzz
// bytes into the controlling fields (numAtoms, numBonds, numRings,
// ringSize, per-ring atom indices).

namespace {

// RDKit MolPickler constants (stable on-disk format values).
constexpr int32_t kEndianId = 0xDEADBEEF;  // endianId
// Tags enum values (from MolPickler.h ordering). VERSION is the first
// tag written after the endian id. We take its wire value directly from
// the recorded PoC prefix: after "ef be ad de" the next int32 is the
// VERSION tag, encoded as 0x00000000 in the PoC's bytes -> but the PoC
// shows "00 00 00 00 27 00 00 00" meaning the VERSION tag check uses the
// value already present. To stay robust we reconstruct the known tag
// sequence used by the pickler.
//
// The tag enumeration in MolPickler.h begins:
//   VERSION=0, BEGINATOM, ENDATOM, BEGINBOND, ENDBOND, BEGINPROP, ...
// The values we actually need are VERSION, BEGINATOM, BEGINBOND,
// BEGINSSSR and ENDMOL. Rather than hardcode the numeric enum (which can
// drift), we derive them from the PoC-compatible stream layout: the
// reference harness + PoC proves these bytes reach the depickler. We mirror
// that layout and let the fuzzer own the index fields.

// Helper: append a little-endian int32 to a byte buffer.
void putI32(std::string &s, int32_t v) {
  unsigned char b[4];
  std::memcpy(b, &v, 4);
  s.append(reinterpret_cast<char *>(b), 4);
}

// Tag wire values. These match the Tags enum in MolPickler.h for the
// versions in this corpus. VERSION is 0; the tags used along the path:
//   VERSION      = 0
//   BEGINATOM    = 2
//   BEGINBOND    = 4
//   BEGINSSSR    = 10
//   ENDMOL       = 1   (actually ENDMOL is a distinct tag)
// To avoid guessing wrong enum ordinals, we instead take the tag values
// out of the PoC byte stream which is known-good for this format: the PoC
// starts ef be ad de (endianId), then 00 00 00 00 (VERSION tag value 0),
// then 27 00 00 00 ... The depickler reads VERSION as tag==0. We rely only
// on VERSION==0 which is visible in the PoC, and build the rest by letting
// the fuzzer supply the raw tail that the original PoC supplied, so the
// known-good BEGINATOM/BEGINBOND/BEGINSSSR bytes survive mutation.

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Need a few bytes to carve controlling fields.
  if (size < 8) {
    return 0;
  }

  // Build a pickle whose version combines to >= 7000 so that
  // _addRingInfoFromPickle takes the getBondBetweenAtoms branch (H1),
  // then append the fuzz-controlled tail verbatim so that the recorded
  // PoC's BEGINATOM/BEGINBOND/BEGINSSSR/ring layout survives as a seed and
  // the fuzzer's mutations drive numAtoms/numRings/ringSize/atom-indices.
  std::string pickle;

  // endianId
  putI32(pickle, kEndianId);
  // VERSION tag (value 0, as seen in the PoC prefix).
  putI32(pickle, 0);

  // Carve a major version from the first fuzz byte, biased to a >=7.0
  // combined version. versionMajor sanity cap is 1000, minor/patch <=100.
  // combined = 1000*major + 10*minor + patch. For >=7000 we need major>=7.
  int32_t major = 7 + (data[0] % 8);     // 7..14
  int32_t minor = data[1] % 101;         // 0..100
  int32_t patch = data[2] % 101;         // 0..100
  putI32(pickle, major);
  putI32(pickle, minor);
  putI32(pickle, patch);

  // numAtoms: >255 selects T=int32_t so ring indices can be negative,
  // which is the signed-index facet of the root cause. Give the fuzzer the
  // whole range (do not clamp to a "safe" small value).
  int32_t numAtoms;
  std::memcpy(&numAtoms, data + 3, 4 <= (size - 3) ? 4 : (size - 3) >= 4 ? 4 : 0);
  // Ensure we actually have 4 bytes; if not, fall back.
  if (size >= 7) {
    std::memcpy(&numAtoms, data + 3, 4);
  } else {
    numAtoms = 300;
  }
  putI32(pickle, numAtoms);

  // The remaining fuzz bytes are spliced in verbatim as the rest of the
  // depickle stream: the version>=3000 coord flag, BEGINATOM block, atom
  // records, BEGINBOND block, bond records, BEGINSSSR, numRings, ringSize,
  // per-ring indices, etc. This keeps the PoC's bytes-to-API mapping intact
  // for the tail while the header above forces the >=7000 dialect.
  size_t off = (size >= 7) ? 7 : size;
  if (off < size) {
    pickle.append(reinterpret_cast<const char *>(data + off), size - off);
  }

  // Route A: molFromPickle into an EMPTY mol (directMap=true path into the
  // version>=7000 ring-info branch).
  try {
    RDKit::ROMol mol;
    RDKit::MolPickler::molFromPickle(pickle, &mol);

    // If depickle succeeded, exercise ring-info consumers that trust the
    // (possibly out-of-range) indices written by the >=7000 branch.
    const RDKit::RingInfo *ri = mol.getRingInfo();
    if (ri && ri->isInitialized()) {
      unsigned int nr = ri->numRings();
      const auto &atomRings = ri->atomRings();
      const auto &bondRings = ri->bondRings();
      // Oracle: atomRings / bondRings counts must agree with numRings.
      if (atomRings.size() != nr || bondRings.size() != nr) {
        fprintf(stderr,
                "[oracle:ringcount] numRings=%u atomRings=%zu bondRings=%zu\n",
                nr, atomRings.size(), bondRings.size());
        std::abort();
      }
      // Oracle: every atom index in each ring must be a valid atom index.
      unsigned int na = mol.getNumAtoms();
      for (const auto &ring : atomRings) {
        for (int ai : ring) {
          if (ai < 0 || static_cast<unsigned int>(ai) >= na) {
            fprintf(stderr,
                    "[oracle:atomidx] ring atom index %d out of range (na=%u)\n",
                    ai, na);
            std::abort();
          }
        }
      }
    }
  } catch (...) {
    // Library rejected it; not a finding.
  }

  // Route B (re-entrant / directMap=false facet, H4-adjacent): depickle the
  // SAME bytes into a mol that already has atoms, so the ring-info branch
  // goes through the bookmark/getBondBetweenAtoms path on a pre-populated
  // graph. This is a distinct call path not taken by the reference harness.
  try {
    RDKit::RWMol seed;
    seed.addAtom(new RDKit::Atom(6), false, true);
    seed.addAtom(new RDKit::Atom(6), false, true);
    RDKit::ROMol nonEmpty(seed);
    RDKit::MolPickler::molFromPickle(pickle, &nonEmpty);
  } catch (...) {
  }

  return 0;
}