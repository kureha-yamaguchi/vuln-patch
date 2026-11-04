#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <sstream>
#include <vector>

#include <GraphMol/MolPickler.h>
#include <GraphMol/ROMol.h>
#include <GraphMol/RingInfo.h>

// H1 harness: drive _addRingInfoFromPickle through the version>=7000 branch.
//
// The reference harness passes (data,size) straight to
// MolPickler::molFromPickle(std::string, ROMol&). We keep that exact mapping as
// the ANCHOR so the recorded PoC remains a valid seed. On top of that, we
// synthesise a second input that forces the version>=7000 dialect, splicing the
// fuzz bytes into the ring section so the fuzzer explores the getBondBetweenAtoms
// path (bonds[ringSize-1] with ringSize==0, NULL bond deref, huge/negative
// ringSize) that the PoC's version<7000 path never exercises.

namespace {

// RDKit pickle Tags (stable enum values from MolPickler.h ordering, written as
// int32 by streamWrite). We only emit the ones needed to steer the parser; we
// reconstruct them indirectly below via real serialization instead of hardcoding
// risky magic numbers.

// Append a little-endian int32 to a byte string.
void putI32(std::string &s, int32_t v) {
  unsigned char b[4];
  b[0] = static_cast<unsigned char>(v & 0xff);
  b[1] = static_cast<unsigned char>((v >> 8) & 0xff);
  b[2] = static_cast<unsigned char>((v >> 16) & 0xff);
  b[3] = static_cast<unsigned char>((v >> 24) & 0xff);
  s.append(reinterpret_cast<char *>(b), 4);
}

// Build a version>=7000 pickle shell. We obtain the correct endian id, VERSION
// tag, and section tags by pickling a real (empty) molecule and copying its
// header format as closely as we can from first principles. To avoid guessing
// tag enum values wrong, we instead construct the header by round-tripping a
// real pickle: pickle an empty ROMol, then rewrite only the version ints and
// numAtoms, and append fuzzer-controlled ring content.
//
// Strategy: pickle a tiny real molecule so the library itself emits the correct
// endianId, VERSION tag and the BEGINATOM/BEGINBOND/BEGINSSSR tag bytes in the
// right places; we then truncate at the ring section and splice our own
// fuzzer-controlled numRings / ringSize / indices after forcing the version
// field to >= 7000.
//
// Because splicing a valid real pickle's internal tag stream precisely is
// fragile, we take the simplest robust route: build a real pickle of an empty
// molecule, bump its recorded version to a high value, and let molFromPickle
// re-parse it. The empty-mol real pickle ends with an SSSR/ENDMOL structure that
// we replace with a fuzzer-driven ring block.

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // ---- ANCHOR: exact reference byte-to-API mapping ----
  std::string serialized(reinterpret_cast<const char *>(data), size);
  try {
    RDKit::ROMol result;
    RDKit::MolPickler::molFromPickle(serialized, result);
  } catch (...) {
  }

  // ---- EXPLORE: force the version>=7000 ring path (H1) ----
  // Obtain a canonical pickle header by serializing an empty molecule, then
  // mutate the three version int32s to combine to >=7000 and append a
  // fuzzer-controlled ring section.
  if (size >= 1) {
    try {
      RDKit::ROMol emptyMol;
      std::string base;
      RDKit::MolPickler::pickleMol(emptyMol, base);

      // The pickle begins with: endianId(int32), VERSION tag(int32),
      // majorVersion(int32), minorVersion(int32), patchVersion(int32).
      // Rewrite major/minor/patch so 1000*major+10*minor+patch >= 7000.
      if (base.size() >= 20) {
        std::string hdr = base;

        // bytes [8..11]  = majorVersion
        // bytes [12..15] = minorVersion
        // bytes [16..19] = patchVersion
        // Derive values from the fuzz input, but keep them "reasonable"
        // (major<=1000, minor<=100, patch<=100) so molFromPickle does not reject
        // them, while the combined value lands >=7000.
        uint8_t mj = data[0];
        uint8_t mn = (size > 1) ? data[1] : 0;
        uint8_t pt = (size > 2) ? data[2] : 0;

        int32_t major = 7 + (mj % 8);     // 7..14
        int32_t minor = mn % 101;         // 0..100
        int32_t patch = pt % 101;         // 0..100

        auto writeI32 = [&](size_t off, int32_t v) {
          hdr[off + 0] = static_cast<char>(v & 0xff);
          hdr[off + 1] = static_cast<char>((v >> 8) & 0xff);
          hdr[off + 2] = static_cast<char>((v >> 16) & 0xff);
          hdr[off + 3] = static_cast<char>((v >> 24) & 0xff);
        };
        writeI32(8, major);
        writeI32(12, minor);
        writeI32(16, patch);

        // Keep the rewritten empty-mol pickle but with the forced version.
        // Feed it in: this re-enters _depickle with version>=7000, exercising
        // the >=7000 branch of _addRingInfoFromPickle whenever an SSSR block is
        // present. The empty-mol base already contains the correct tag framing.
        RDKit::ROMol r1;
        RDKit::MolPickler::molFromPickle(hdr, r1);

        // Second variant: take the forced-version header up through numAtoms and
        // splice a raw fuzzer-controlled tail. The numAtoms field sits right
        // after the 5 header int32s (offset 20). We set numAtoms>255 so T=int32
        // (indices can be negative), numBonds, and then let the remaining fuzz
        // bytes form the atom/bond/ring stream the parser consumes.
        if (hdr.size() >= 24 && size > 3) {
          std::string spliced = hdr.substr(0, 20);
          // numAtoms: choose >255 to force int32 index encoding
          int32_t numAtoms = 256 + (data[0] % 64);
          putI32(spliced, numAtoms);
          // Append remaining fuzz bytes as the rest of the pickle body; the
          // parser will consume numBonds, flag, tags and ring data from here.
          // The fuzzer mutates these to reach BEGINSSSR with ringSize==0 or an
          // unbonded ring, triggering the getBondBetweenAtoms NULL/-1 path.
          spliced.append(reinterpret_cast<const char *>(data + 3), size - 3);

          RDKit::ROMol r2;
          RDKit::MolPickler::molFromPickle(spliced, r2);
        }
      }
    } catch (...) {
    }
  }

  return 0;
}