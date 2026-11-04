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

// Pickle Tags we need (mirroring MolPickler::Tags enum ordinals used on the wire).
// These values are written as int32_t to the stream by the real pickler; we
// reproduce only the tags that steer the depickle control flow we care about.
// To avoid guessing raw enum ordinals, we instead construct the molecule with
// the real library pickler and then surgically replace the ring section with
// fuzzed bytes.

// Helper: append an int32 little-endian.
static void putI32(std::string &s, int32_t v) {
  unsigned char b[4];
  std::memcpy(b, &v, 4);
  s.append(reinterpret_cast<char *>(b), 4);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 8) {
    return 0;
  }

  // --------------------------------------------------------------------------
  // Strategy: We need to reach _addRingInfoFromPickle on the version>=7000
  // branch (H3). Rather than hand-assemble the entire binary pickle format
  // (whose exact tag ordinals we cannot see declared here), we:
  //   1. Build a small, real molecule with a ring using the public API,
  //   2. Serialize it with MolPickler::pickleMol -> a byte-accurate pickle,
  //   3. Depickle it back, but FIRST splice fuzz-controlled bytes into the
  //      tail of the pickle (which, for a molecule that has ring info, holds
  //      the SSSR ring record: numRings, ringSize and per-ring atom indices).
  //
  // This guarantees we land inside the depickle machinery along the real
  // molFromPickle -> _depickle -> _addRingInfoFromPickle route, and gives the
  // fuzzer direct byte control over the ring count / ring size / atom index
  // fields that H3's unchecked getBondBetweenAtoms(atoms[j-1],atoms[j])
  // dereferences.
  // --------------------------------------------------------------------------

  // Build a template molecule with >255 atoms (forces int32_t T on depickle)
  // arranged as a ring so that pickleMol emits a BEGINSSSR record.
  std::string basePickle;
  try {
    RDKit::RWMol m;
    const unsigned int N = 300;  // >255 so int32_t T path is selected
    for (unsigned int i = 0; i < N; ++i) {
      RDKit::Atom *a = new RDKit::Atom(6);
      m.addAtom(a, true, true);
    }
    // Connect into one big ring.
    for (unsigned int i = 0; i + 1 < N; ++i) {
      m.addBond(i, i + 1, RDKit::Bond::SINGLE);
    }
    m.addBond(N - 1, 0, RDKit::Bond::SINGLE);

    // Make sure ring info is populated so the pickle carries a BEGINSSSR block.
    RDKit::ROMol romol(m);
    RDKit::MolPickler::pickleMol(romol, basePickle,
                                 RDKit::PicklerOps::AllProps);
  } catch (...) {
    return 0;
  }

  if (basePickle.size() < 16) {
    return 0;
  }

  // --------------------------------------------------------------------------
  // Variant construction: overwrite the version fields in the header so that
  // the depickler computes majorVersion >= 7000 and takes H3's else-branch
  // (bonds derived from atom pairs). Layout at the front of a v!=1 pickle:
  //   [0..3]   endianId (int32)
  //   [4..7]   VERSION tag (int32)
  //   [8..11]  majorVersion (int32)
  //   [12..15] minorVersion (int32)
  //   [16..19] patchVersion (int32)
  // majorVersion is combined as 1000*major + 10*minor + patch, and must stay
  // under the "unreasonable version numbers" check (major<=1000, minor<=100,
  // patch<=100). We pick major=7, minor=0, patch=0 => 7000.
  // --------------------------------------------------------------------------
  std::string pk = basePickle;
  if (pk.size() >= 20) {
    // Leave endianId and VERSION tag intact (they are validated); only rewrite
    // the version triple to select the >=7000 branch.
    std::string hdr;
    putI32(hdr, 7);  // majorVersion
    putI32(hdr, 0);  // minorVersion
    putI32(hdr, 0);  // patchVersion
    // bytes [8..19]
    std::memcpy(&pk[8], hdr.data(), 12);
  }

  // --------------------------------------------------------------------------
  // Now splice the fuzz bytes into the TAIL of the pickle. The ring record
  // (numRings, ringSize, atom indices) lives near the end, after the atom and
  // bond blocks. By overwriting a fuzzer-chosen window of the tail with fuzz
  // bytes, libFuzzer gains control of exactly the ringSize / atom-index values
  // that _addRingInfoFromPickle reads and feeds, unchecked, into
  // getBondBetweenAtoms on the >=7000 path.
  // --------------------------------------------------------------------------
  // Carve an offset and a length from the first bytes of the fuzz input.
  uint32_t offRaw = (uint32_t)data[0] | ((uint32_t)data[1] << 8) |
                    ((uint32_t)data[2] << 16) | ((uint32_t)data[3] << 24);
  const uint8_t *payload = data + 4;
  size_t payloadLen = size - 4;

  // Place the splice somewhere in the second half of the pickle, where the
  // ring / trailing records sit, but never clobber the validated header.
  size_t tailStart = pk.size() / 2;
  if (tailStart < 20) tailStart = 20;
  size_t spliceOff = tailStart;
  if (pk.size() > tailStart) {
    spliceOff = tailStart + (offRaw % (pk.size() - tailStart + 1));
  }
  if (spliceOff > pk.size()) spliceOff = pk.size();

  // Write fuzz bytes from spliceOff onwards, extending the pickle so the
  // fuzzer can also append entirely new record bytes.
  pk.resize(spliceOff);
  pk.append(reinterpret_cast<const char *>(payload), payloadLen);

  // --------------------------------------------------------------------------
  // Drive the (possibly corrupt) pickle through the real public depickle API.
  // This exercises molFromPickle -> _depickle<int32_t> -> _addRingInfoFromPickle
  // on the version>=7000 branch (H3).
  // --------------------------------------------------------------------------
  try {
    RDKit::ROMol result;
    RDKit::MolPickler::molFromPickle(pk, result);
  } catch (...) {
    // Library-signalled errors (bad format, bookmarks, etc.) are expected.
  }

  // --------------------------------------------------------------------------
  // Secondary route: also feed the RAW fuzz bytes (minus our 4-byte control
  // prefix) directly as a standalone pickle via the string entry point. This
  // keeps the recorded-PoC byte mapping reachable (the PoC is a complete
  // pickle on its own) so mutations of it continue to drive the parser, while
  // the spliced variant above steers toward the >=7000 sibling path.
  // --------------------------------------------------------------------------
  try {
    std::string raw(reinterpret_cast<const char *>(data), size);
    RDKit::ROMol result2;
    RDKit::MolPickler::molFromPickle(raw, result2);
  } catch (...) {
  }

  return 0;
}