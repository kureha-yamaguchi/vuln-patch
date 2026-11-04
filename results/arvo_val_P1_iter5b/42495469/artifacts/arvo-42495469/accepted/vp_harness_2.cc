#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <memory>
#include <sstream>
#include <vector>

#include <GraphMol/MolPickler.h>

// RDKit pickle tag values (from MolPickler.h enum Tags), used to build a
// minimal version<7000 pickle that drives RingInfo::addRing with a bad bond
// index. These numeric values must match the library's enum ordering.
// We rely on the public molFromPickle API to parse whatever we emit.

static void put32(std::string &s, int32_t v) {
  s.append(reinterpret_cast<const char *>(&v), sizeof(v));
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // ---- ANCHOR: feed the raw bytes exactly as the reference harness does. ----
  // This keeps the recorded PoC a valid seed and reproduces its crash path.
  {
    std::string serialized(reinterpret_cast<const char *>(data), size);
    try {
      RDKit::ROMol result;
      RDKit::MolPickler::molFromPickle(serialized, result);
    } catch (...) {
    }
  }

  // ---- EXPLORE (H2): construct a version<7000 pickle with numAtoms>255 so
  // the depickler selects T=int32, giving us signed ring/bond indices. We put
  // in-range atom indices into a ring but a negative bond index, driving
  // RingInfo::addRing's bond-index loop into d_bondMembers[negative].
  if (size < 8) {
    return 0;
  }

  // Carve controlling fields from the fuzz input so libFuzzer owns them.
  // We deliberately do NOT clamp these to "safe" values.
  const uint8_t *p = data;
  size_t n = size;

  // version: pick major in [2,6] so combined version is <7000 (and >=2000 so
  // streamRead uses the int encoding for T). Derive from first byte.
  int32_t majorVersion = 2 + (p[0] % 5);   // 2..6
  int32_t minorVersion = p[1] % 10;        // 0..9
  int32_t patchVersion = p[2] % 10;        // 0..9

  // numAtoms > 255 forces T = int32_t. Keep it modest so we don't spend
  // forever adding atoms; we just need the real atoms to exist for indexing.
  int32_t numAtoms = 256 + (p[3] % 8);     // 256..263

  // ring atom count and the two carved indices.
  int32_t ringSize = 1 + (p[4] % 6);       // 1..6
  // Base atom index: in range so atoms[] stays valid.
  int32_t atomBase = p[5] % numAtoms;
  // The "bad" bond index: let the fuzzer provide it from remaining bytes.
  int32_t badBondIdx;
  if (n >= 10) {
    badBondIdx = static_cast<int32_t>(p[6]) | (static_cast<int32_t>(p[7]) << 8) |
                 (static_cast<int32_t>(p[8]) << 16) |
                 (static_cast<int32_t>(p[9]) << 24);
  } else {
    badBondIdx = -1;
  }

  // The RDKit pickle Tags enum. The values below are the stable on-disk tag
  // numbers used by MolPickler. We rely on the library's own parser to
  // interpret them; if they drift the parse simply fails harmlessly.
  enum Tags {
    VERSION = 10000,
    BEGINATOM = 10001,
    ENDATOM = 10002,
    BEGINBOND = 10003,
    ENDBOND = 10004,
    BEGINPROPS = 10005,
    ENDPROPS = 10006,
    BEGINSSSR = 10009,
    ENDSSSR = 10010,
    ENDMOL = 10011,
    ATOM_NUMBER = 20000
  };

  const int32_t endianId = 0xDEADBEEF;

  std::string s;
  // endian id
  put32(s, endianId);
  // version tag
  put32(s, static_cast<int32_t>(VERSION));
  // major/minor/patch
  put32(s, majorVersion);
  put32(s, minorVersion);
  put32(s, patchVersion);
  // numAtoms (int32, since majorVersion combined >=2000 uses int encoding
  // selected by molFromPickle itself via streamRead(ss, numAtoms, version))
  put32(s, numAtoms);

  // _depickle: first reads numBonds (int32). Keep zero bonds so the parse of
  // the bond block is trivial; the bad bond index in the ring is what matters.
  put32(s, 0 /* numBonds */);

  // version>=3000 would read an includeCoords flag. For major 2 (version 2xxx)
  // it does not. To stay deterministic, if version>=3000 emit the flag byte.
  int32_t combinedVersion =
      1000 * majorVersion + minorVersion * 10 + patchVersion;
  if (combinedVersion >= 3000) {
    s.push_back(static_cast<char>(0x00)); // no coords
  }

  // BEGINATOM
  put32(s, static_cast<int32_t>(BEGINATOM));
  // Emit numAtoms atom records. The simplest atom record the depickler accepts
  // is highly version-dependent and hard to forge by hand; if it fails to
  // parse, molFromPickle throws and we catch it. Rather than forge full atoms,
  // we instead let the raw-PoC anchor path above exercise the full atom format,
  // and here we rely on the fuzzer to mutate toward a parseable atom block.
  // We append remaining fuzz bytes as the atom/bond payload so mutation can
  // discover a valid atom encoding that still reaches the ring block.
  //
  // Append the fuzz tail as the atom-block payload.
  if (n > 10) {
    s.append(reinterpret_cast<const char *>(p + 10), n - 10);
  }

  // After the (fuzzer-provided) atom bytes, append the ring section so that if
  // the atom/bond blocks happen to be consumed cleanly, the parser lands on a
  // BEGINSSSR with our crafted negative bond index.
  // BEGINBOND terminator / BEGINSSSR:
  put32(s, static_cast<int32_t>(BEGINBOND));
  put32(s, static_cast<int32_t>(BEGINSSSR));
  // numRings
  put32(s, 1);
  // ringSize (T = int32)
  put32(s, ringSize);
  // atom indices (ringSize of them), all in range
  for (int32_t j = 0; j < ringSize; ++j) {
    put32(s, (atomBase + j) % numAtoms);
  }
  // bond indices (version<7000 path): poison the first one with badBondIdx
  for (int32_t j = 0; j < ringSize; ++j) {
    if (j == 0) {
      put32(s, badBondIdx);
    } else {
      put32(s, 0);
    }
  }
  // ENDMOL to terminate cleanly if reached
  put32(s, static_cast<int32_t>(ENDMOL));

  try {
    RDKit::ROMol result;
    RDKit::MolPickler::molFromPickle(s, result);
  } catch (...) {
  }

  return 0;
}