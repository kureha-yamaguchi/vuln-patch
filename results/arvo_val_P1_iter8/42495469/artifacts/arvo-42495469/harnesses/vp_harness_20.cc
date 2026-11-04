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

// Pickle tag values and constants mirror the on-wire format read by
// MolPickler::molFromPickle / _depickle. We reconstruct a minimal valid
// header so the fuzzer starts INSIDE the depickle dialect and can drive the
// BEGINSGROUP / BEGINCONFS count-trust path (H4) rather than the SSSR path
// the recorded PoC exercises.
//
// endianId and VERSION are the first two int32 fields molFromPickle checks.
static const int32_t kEndianId = 0xDEADBEEF;   // "ef be ad de" little-endian
static const int32_t kVersionTag = 10;         // Tags::VERSION

// A subset of MolPickler::Tags enumeration values (declared in MolPickler.h,
// used here only as literal stream bytes we emit into our synthetic pickle).
enum {
  T_BEGINATOM = 1,
  T_ENDATOM = 2,
  T_BEGINBOND = 3,
  T_ENDBOND = 4,
  T_BEGINSSSR = 11,
  T_BEGINPROPS = 14,
  T_ENDPROPS = 15,
  T_BEGINSGROUP = 22,
  T_BEGINSTEREOGROUP = 25,
  T_BEGINCONFS = 7,
  T_ENDMOL = 100
};

static void putI32(std::string &s, int32_t v) {
  s.append(reinterpret_cast<const char *>(&v), sizeof(v));
}
static void putU8(std::string &s, unsigned char v) {
  s.push_back(static_cast<char>(v));
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // ---------------------------------------------------------------------
  // ROUTE 1 (ANCHOR): exact reference mapping so the recorded PoC still
  // reaches molFromPickle -> _depickle -> _addRingInfoFromPickle verbatim.
  // ---------------------------------------------------------------------
  {
    FuzzedDataProvider fdp(data, size);
    std::string serializedMolString = fdp.ConsumeRemainingBytesAsString();
    try {
      RDKit::ROMol result;
      RDKit::MolPickler::molFromPickle(serializedMolString, result);
    } catch (...) {
      // swallow: library may legitimately throw on malformed pickles
    }
  }

  // ---------------------------------------------------------------------
  // ROUTE 2 (NEW): synthesize a well-formed-enough pickle header with an
  // empty atom/bond section, then steer _depickle into the
  // BEGINSGROUP / BEGINCONFS branches whose counts (tmpInt) are read
  // straight from the stream and used to size std::vector<unsigned int>
  // and drive loops with no bound against reality (H4). The fuzzer owns
  // the branch selector and the count field.
  // ---------------------------------------------------------------------
  if (size >= 8) {
    // carve controlling fields from the tail of the fuzz input
    unsigned char branchSel = data[size - 1];

    int32_t count;
    std::memcpy(&count, data + size - 5, sizeof(count));  // attacker count

    // Build the synthetic pickle. Use a current-era version so the
    // post-header numAtoms is read (and the <= 255 path picks unsigned char,
    // keeping atom decoding trivial / empty here).
    std::string p;
    putI32(p, kEndianId);     // endian id
    putI32(p, kVersionTag);   // VERSION tag
    putI32(p, 16);            // majorVersion  -> 16000+ when combined
    putI32(p, 0);             // minorVersion
    putI32(p, 0);             // patchVersion
    // majorVersion collapses to 16*1000 = 16000 (>= 3000, < 4000-boundary
    // handling after depickle). numAtoms follows:
    putI32(p, 0);             // numAtoms = 0  -> _depickle<unsigned char>,
                              // directMap = true, atom/bond loops no-op.

    // Now we are inside _depickle. It reads:
    //   int32 numBonds
    putI32(p, 0);             // numBonds = 0

    // version >= 3000 => read one flag byte (includeCoords bit 7)
    putU8(p, 0x00);           // no coords

    // BEGINATOM tag expected (numAtoms loop runs 0 times)
    putI32(p, T_BEGINATOM);
    // BEGINBOND tag expected (numBonds loop runs 0 times)
    putI32(p, T_BEGINBOND);

    // Next tag read: decide which count-trust branch to exercise.
    // We skip BEGINSSSR (the PoC's path) and go straight to a sibling
    // record so the new route is distinct.
    int sel = branchSel % 3;
    if (sel == 0) {
      // BEGINSGROUP: _depickle reads int32 tmpInt then loops that many
      // times constructing substance groups from the stream.
      putI32(p, T_BEGINSGROUP);
      putI32(p, count);       // attacker-controlled substance-group count
      // (no further bytes: loop body will hit EOF -> stream failure ->
      //  exception, OR corrupt on an unchecked count before that.)
    } else if (sel == 1) {
      // BEGINCONFS: _depickle reads int32 tmpInt, allocates
      // std::vector<unsigned int> cids(tmpInt) and loops reading
      // conformers -> oversized allocation / unchecked loop count.
      putI32(p, T_BEGINCONFS);
      putI32(p, count);       // attacker-controlled conformer count
    } else {
      // Mixed: an SSSR record first (empty), then straight into a
      // BEGINCONFS with the attacker count, exercising the tag-chain
      // transition the single-record harnesses do not.
      putI32(p, T_BEGINSSSR);
      putU8(p, 0x00);         // numRings = 0 (unsigned char T)
      putI32(p, T_BEGINCONFS);
      putI32(p, count);
    }

    // Terminate (if the loop happens to consume nothing) with ENDMOL so
    // well-behaved paths don't dangle.
    putI32(p, T_ENDMOL);

    // Let the fuzzer also append its own raw bytes so mutation can fill
    // the conformer/sgroup payloads with meaningful content, deepening
    // the branch instead of always hitting EOF.
    p.append(reinterpret_cast<const char *>(data), size);

    try {
      RDKit::ROMol result;
      RDKit::MolPickler::molFromPickle(p, result);
    } catch (...) {
      // malformed-by-construction; library exceptions are expected
    }
  }

  return 0;
}