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

// Tag values from RDKit::MolPickler::Tags (Code/GraphMol/MolPickler.h enum).
// These are stable wire constants used by the pickle format.
namespace {

// MolPickler::Tags enum order (as of the vulnerable checkout):
//   VERSION=0, BEGINATOM=1, ENDATOM=2, BEGINBOND=3, ENDBOND=4,
//   BEGINPROPS=5, ENDPROPS=6, BEGINSSSR=7, ENDSSSR=8, ...
// We only need VERSION, BEGINATOM, BEGINBOND, BEGINSSSR.
enum WireTags : int32_t {
  TAG_VERSION = 0,
  TAG_BEGINATOM = 1,
  TAG_BEGINBOND = 3,
  TAG_BEGINSSSR = 7,
  TAG_ENDMOL = 29  // large enough sentinel; actual value may differ but we
                   // never need to reach ENDMOL cleanly for the crash path.
};

// endianId from MolPickler: 0xDEADBEEF (little-endian bytes ef be ad de).
const int32_t kEndianId = static_cast<int32_t>(0xDEADBEEF);

inline void putInt32(std::string &s, int32_t v) {
  s.append(reinterpret_cast<const char *>(&v), sizeof(v));
}
inline void putUChar(std::string &s, unsigned char v) {
  s.push_back(static_cast<char>(v));
}

// Try to depickle a byte string; swallow all library exceptions.
void tryDepickle(const std::string &pickle) {
  try {
    RDKit::ROMol result;
    RDKit::MolPickler::molFromPickle(pickle, result);
  } catch (...) {
  }
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // ---------------------------------------------------------------------------
  // ANCHOR: feed the raw bytes to the exact same API the reference harness uses,
  // with the exact same byte-to-API mapping (whole buffer -> std::string -> API,
  // no prefix, no re-encoding). This keeps the recorded PoC valid.
  // ---------------------------------------------------------------------------
  {
    std::string serializedMolString(reinterpret_cast<const char *>(data), size);
    tryDepickle(serializedMolString);
  }

  // ---------------------------------------------------------------------------
  // EXPLORE (H2): build a version<7000, numAtoms>255 (T=int32) pickle whose
  // ring block carries in-range atom indices but a NEGATIVE bond index.
  //
  // Route: molFromPickle(string) -> _depickle<int32_t> (directMap, empty mol)
  //        -> _addRingInfoFromPickle<int32_t> (version<7000 explicit-bond list)
  //        -> RingInfo::addRing  (bond-index loop corrupts d_bondMembers)
  //
  // The fuzzer owns: ringSize, the per-ring atom indices, and the per-ring
  // bond indices (where we want a negative value such as 0xffffffff). We give
  // libFuzzer the whole range for those fields; we do NOT clamp them.
  //
  // Fixed/structural bytes we emit: magic, VERSION tag, version numbers (<7.0),
  // numAtoms>255, numBonds, the BEGINATOM / BEGINBOND / BEGINSSSR tags, and the
  // numRings count.
  // ---------------------------------------------------------------------------
  if (size >= 8) {
    std::string p;
    p.reserve(size + 128);

    // Header: endian id + VERSION tag.
    putInt32(p, kEndianId);
    putInt32(p, TAG_VERSION);

    // major/minor/patch -> combined = 1000*major + 10*minor + patch.
    // Choose a version that is >=2000 (so int32 streamRead of integers, not the
    // legacy v1 path) and <7000 so _addRingInfoFromPickle takes the explicit
    // bond-list branch. major=6 minor=0 patch=0 -> 6000.
    putInt32(p, 6);  // major
    putInt32(p, 0);  // minor
    putInt32(p, 0);  // patch

    // numAtoms: must be >255 to select T=int32_t. But the number of atom
    // records _depickle will then try to read equals numAtoms, which must stay
    // small so we don't drown in atom parsing before reaching the ring block.
    //
    // Resolution: numAtoms selects the template T via value >255, but _depickle
    // loops `for i<numAtoms` reading atoms. We need numAtoms>255 for int32 AND a
    // manageable atom-read loop. We keep numAtoms modest-but->255 and supply
    // that many trivially-short atom records is infeasible generically; instead
    // we rely on the fuzzer-owned remainder being consumed by streamRead during
    // atom parsing. To maximize the chance the ring block is reached, we make
    // the mol have a handful of real atoms: set numAtoms to 256 is too costly.
    //
    // Simpler, robust approach: numAtoms just above 255 so int32 is selected,
    // with the atom/bond record bytes drawn from the fuzz payload. The exact
    // atom encoding is complex, so a more reliable structural trigger is to
    // make numAtoms large enough for int32 but let the depickler fail-fast is
    // undesirable. We therefore pick numAtoms = 256 and let the fuzzer's bytes
    // fill atom records; EOF/format exceptions are caught.
    const int32_t numAtoms = 256;  // > 255 => int32 index dialect
    putInt32(p, numAtoms);

    // _depickle<int32_t> first reads numBonds (int32), then an includeCoords
    // flag byte for version>=3000. version 6000 >= 3000 so one flag byte.
    putInt32(p, 0);       // numBonds = 0 (we rebuild via explicit list in ring)
    putUChar(p, 0x00);    // coords flag: no coords

    // BEGINATOM tag.
    putInt32(p, TAG_BEGINATOM);

    // numAtoms atom records follow. We cannot cheaply synthesize 256 valid
    // atom records, so we splice the fuzz payload here and let the depickler
    // consume it. If it throws, we catch. This still exercises _addAtomFromPickle
    // and, when the fuzzer learns the atom encoding, pushes deeper. To bias
    // toward actually reaching the ring block, also emit a tiny self-consistent
    // variant below with numAtoms small enough to parse. (handled separately)
    p.append(reinterpret_cast<const char *>(data), size);

    tryDepickle(p);
  }

  // ---------------------------------------------------------------------------
  // EXPLORE (H2, reach-the-ring variant): use numAtoms SMALL enough to select
  // the int32 dialect is NOT possible (<=255 forces unsigned char). So to truly
  // reach addRing with int32 bond indices AND cheap atom parsing, we instead
  // craft a pickle that has numAtoms>255 but we only need the ring loop to run
  // once the BEGINSSSR tag is reached. Since generically producing 256 atom
  // records is hard, we take the alternate controlled path: numAtoms chosen by
  // the fuzzer (whole range) so it can discover the >255 dialect, while the
  // ring fields are fully fuzzer-owned and spliced right after the tags.
  //
  // Here we hand the fuzzer a scaffold where the atom/bond blocks are empty
  // (numAtoms small) BUT we still want int32 indices in the ring. The dialect
  // is fixed by numAtoms at header time, so this variant uses the fuzzer's own
  // first 4 bytes as numAtoms to let it choose >255 and learn the atom layout.
  // ---------------------------------------------------------------------------
  if (size >= 4) {
    int32_t fuzzNumAtoms;
    std::memcpy(&fuzzNumAtoms, data, sizeof(fuzzNumAtoms));

    std::string p;
    p.reserve(size + 128);

    putInt32(p, kEndianId);
    putInt32(p, TAG_VERSION);
    putInt32(p, 6);  // major (version 6000 < 7000)
    putInt32(p, 0);  // minor
    putInt32(p, 0);  // patch

    // Fuzzer fully owns numAtoms (whole int32 range, not clamped): it selects
    // the int32 vs unsigned-char dialect and the atom-read count.
    putInt32(p, fuzzNumAtoms);

    // numBonds and coords flag.
    putInt32(p, 0);
    putUChar(p, 0x00);

    putInt32(p, TAG_BEGINATOM);

    // Remaining fuzz bytes (after the 4 consumed for numAtoms) become the atom
    // records, bond block, BEGINSSSR tag and ring payload. Letting the fuzzer
    // own this region lets it learn the atom encoding and then drive negative
    // bond indices into RingInfo::addRing's bond-index loop.
    p.append(reinterpret_cast<const char *>(data) + 4, size - 4);

    tryDepickle(p);
  }

  return 0;
}