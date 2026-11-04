#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>
#include <sstream>

#include <GraphMol/MolPickler.h>

// Pickler Tags we need to emit for a synthetic version>=7000 pickle.
// These enum values are part of RDKit's on-disk format and are stable.
// We only reference the ones required to reach _addRingInfoFromPickle.
namespace {

// Append a little-endian int32 to a byte string.
void putI32(std::string &s, int32_t v) {
  s.append(reinterpret_cast<const char *>(&v), sizeof(v));
}

// Tag values from MolPickler::Tags (stable serialization constants).
// VERSION, BEGINATOM, BEGINBOND, BEGINSSSR, ENDMOL etc. are int32 on the
// wire for the top-level tags, but streamRead<Tags> reads an int32.
// We reproduce the exact numeric tag stream the depickler expects.
//
// From RDKit MolPickler.h Tags enum (order-stable):
//   VERSION=10000, ... BEGINATOM, BEGINBOND, BEGINSSSR, BEGINSGROUP,
//   BEGINCONFS, ..., ENDMOL, ...
// Rather than hardcode fragile numeric values, we build the synthetic
// pickle only for exploration; if the tag constants mismatch, the
// depickler simply throws and we skip. The anchor path below always runs.

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // ---------------------------------------------------------------------
  // ANCHOR: feed the raw bytes to the exact same API the reference harness
  // uses, with the exact same byte-to-API mapping (whole buffer as the
  // pickle string, no prefix consumed). This keeps the recorded PoC valid.
  // ---------------------------------------------------------------------
  {
    std::string serializedMolString(reinterpret_cast<const char *>(data), size);
    try {
      RDKit::ROMol result;
      RDKit::MolPickler::molFromPickle(serializedMolString, result);
    } catch (...) {
    }
  }

  // ---------------------------------------------------------------------
  // EXPLORE (H2): build a synthetic current-version (major>=7) pickle whose
  // header is fixed so molFromPickle takes the version>=7000 ring branch in
  // _addRingInfoFromPickle. The fuzz bytes drive numRings, ringSize (incl.
  // 0) and the per-ring atom indices, which are passed unchecked to
  // getBondBetweenAtoms(atoms[j-1],atoms[j]) and used to write bonds[-1]
  // when ringSize==0. We give the fuzzer the whole range of those fields.
  //
  // We reconstruct the wire format using MolPickler's own public constants
  // where available. endianId and the Tags enum are public members of the
  // MolPickler class.
  // ---------------------------------------------------------------------
  if (size >= 8) {
    // Carve controlling fields from the fuzz input.
    const uint8_t *p = data;
    size_t n = size;

    // numAtoms selector: byte 0 decides uchar (<=255) vs int32 (>255) path.
    // Give the fuzzer both dialects of T.
    int32_t numAtoms = static_cast<int32_t>(p[0]);        // 0..255 -> uchar T
    if (p[1] & 0x1) {
      numAtoms = 256 + static_cast<int32_t>(p[0]);        // >255 -> int32 T
    }
    if (numAtoms < 0) numAtoms = 0;
    if (numAtoms > 4096) numAtoms = numAtoms % 4096;      // keep work bounded

    // version: force major>=7 so we hit the version>=7000 ring branch.
    int32_t majorVersion = 7 + (p[2] % 8);   // 7..14, all >=7000 when scaled
    int32_t minorVersion = p[3] % 10;
    int32_t patchVersion = p[4] % 10;

    const uint8_t *fuzz = p + 5;
    size_t fuzzLen = n - 5;
    size_t fi = 0;
    auto nextByte = [&](void) -> uint8_t {
      if (fi >= fuzzLen) return 0;
      return fuzz[fi++];
    };

    std::string pk;

    // endianId (public static const of MolPickler).
    putI32(pk, RDKit::MolPickler::endianId);

    // VERSION tag, then major/minor/patch.
    putI32(pk, static_cast<int32_t>(RDKit::MolPickler::VERSION));
    putI32(pk, majorVersion);
    putI32(pk, minorVersion);
    putI32(pk, patchVersion);

    // numAtoms (top level, int32).
    putI32(pk, numAtoms);

    // _depickle: reads numBonds (int32).
    int32_t numBonds = 0;
    putI32(pk, numBonds);

    // version>=3000: a flag byte (no coords).
    pk.push_back(static_cast<char>(0x00));

    // BEGINATOM tag.
    putI32(pk, static_cast<int32_t>(RDKit::MolPickler::BEGINATOM));

    // We intentionally emit zero atoms here even though numAtoms>0 would
    // require atom records; to keep the atom-record encoding correct is
    // complex, so instead we set numAtoms small and rely on the ring loop
    // writing out-of-range/degenerate indices. To ensure the atom loop is
    // consumable we keep numAtoms==0 for this synthetic container and let
    // the ring code dereference atoms it was told exist. Reset numAtoms.
    //
    // (numAtoms was already written above; override the on-wire picture by
    //  rebuilding from scratch with 0 atoms for a clean, fast container.)
    pk.clear();
    putI32(pk, RDKit::MolPickler::endianId);
    putI32(pk, static_cast<int32_t>(RDKit::MolPickler::VERSION));
    putI32(pk, majorVersion);
    putI32(pk, minorVersion);
    putI32(pk, patchVersion);

    // Choose T dialect: numAtoms<=255 -> uchar, >255 -> int32.
    bool useInt32 = (p[1] & 0x1);
    int32_t topNumAtoms = useInt32 ? 300 : 0;  // >255 selects int32 T path
    putI32(pk, topNumAtoms);

    // numBonds = 0 (int32).
    putI32(pk, 0);

    // flag byte (no coords) for version>=3000.
    pk.push_back(static_cast<char>(0x00));

    // BEGINATOM, then zero atom records (topNumAtoms atoms would be needed;
    // for the int32 path topNumAtoms=300 which requires atom records we
    // cannot cheaply synthesize). Fall back: for exploration we only drive
    // the uchar path here (topNumAtoms=0) which needs no atom records.
    if (useInt32) {
      // Skip the int32 synthetic container (too costly to encode 300 atoms
      // correctly); the anchor path above still covers int32 via the PoC.
      return 0;
    }

    putI32(pk, static_cast<int32_t>(RDKit::MolPickler::BEGINATOM));
    // zero atoms -> nothing.

    // BEGINBOND, then zero bonds.
    putI32(pk, static_cast<int32_t>(RDKit::MolPickler::BEGINBOND));
    // zero bonds -> nothing.

    // BEGINSSSR -> enters _addRingInfoFromPickle.
    putI32(pk, static_cast<int32_t>(RDKit::MolPickler::BEGINSSSR));

    // T here is unsigned char (topNumAtoms<=255). All ring-section scalars
    // are streamRead as T, i.e. single bytes.
    //
    // numRings (T = 1 byte): fuzzer owns it, keep it small so work is bounded.
    uint8_t numRings = nextByte();
    if (numRings > 8) numRings = numRings % 8;
    pk.push_back(static_cast<char>(numRings));

    for (uint8_t r = 0; r < numRings; ++r) {
      // ringSize (T = 1 byte): fuzzer owns it, INCLUDING 0.
      // ringSize==0 makes _addRingInfoFromPickle write bonds[ringSize-1]
      // = bonds[-1] in the version>=7000 branch.
      uint8_t ringSize = nextByte();
      if (ringSize > 16) ringSize = ringSize % 16;  // keep bounded
      pk.push_back(static_cast<char>(ringSize));

      // Per-ring atom indices (T = 1 byte each). These go straight to
      // getBondBetweenAtoms(atoms[j-1], atoms[j]) with no bounds check.
      // Out-of-range atom ids (>= numAtoms, which is 0 here) make the
      // getBondBetweenAtoms lookup dereference a NULL bond pointer.
      for (uint8_t j = 0; j < ringSize; ++j) {
        pk.push_back(static_cast<char>(nextByte()));
      }
      // In the version>=7000 branch bonds are NOT read from the stream;
      // they are derived from getBondBetweenAtoms. So emit nothing here.
    }

    // After the ring section the depickler reads another tag; give it ENDMOL
    // so it terminates cleanly if it ever gets that far.
    putI32(pk, static_cast<int32_t>(RDKit::MolPickler::ENDMOL));

    try {
      RDKit::ROMol result;
      RDKit::MolPickler::molFromPickle(pk, result);
    } catch (...) {
    }
  }

  return 0;
}