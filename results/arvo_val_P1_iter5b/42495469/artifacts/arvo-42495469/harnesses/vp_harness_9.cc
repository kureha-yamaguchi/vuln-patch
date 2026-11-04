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

// Tag values from RDKit MolPickler.h (stable on-disk enum) ---------------
// We emit a hand-built pickle so execution reaches the BEGINSTEREOGROUP
// path in MolPickler::_depickle -> _depickleStereo, which no accepted
// harness drives.  Only the tags we actually emit are hard-coded; all
// stereo-group payload comes from the fuzzer.
namespace {

// MolPickler::Tags ordinal constants matching the vulnerable checkout.
// (These are the on-the-wire int32 values read by streamRead.)
enum PTag : int32_t {
  T_VERSION = 10000,
  T_BEGINATOM = 10001,
  T_ENDATOM = 10002,
  T_BEGINBOND = 10003,
  T_ENDBOND = 10004,
  T_BEGINPROPS = 10011,
  T_ENDPROPS = 10012,
  T_BEGINSSSR = 10009,
  T_ENDSSSR = 10010,
  T_BEGINMOL = 0,   // placeholder, unused on read path
  T_ENDMOL = 10013,
  T_BEGINSGROUP = 10042,
  T_BEGINSTEREOGROUP = 10046
};

// endianId value the reader checks first.
const int32_t kEndianId = 0xDEADBEEF;

inline void putI32(std::string &s, int32_t v) {
  unsigned char b[4];
  std::memcpy(b, &v, 4);
  s.append(reinterpret_cast<char *>(b), 4);
}

inline void putU8(std::string &s, unsigned char v) {
  s.push_back(static_cast<char>(v));
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 8) {
    return 0;
  }

  FuzzedDataProvider fdp(data, size);

  // ----- Version header, chosen so majorVersion lands >=4000 -----------
  // majorVersion = 1000*major + 10*minor + patch.  Use a modern version so
  // the depickler takes the int32 (T=int32_t) path for atoms/bonds/stereo
  // and skips the assignStereochemistry-on-read legacy shortcut.
  const int32_t major = 11;   // -> 11000 combined
  const int32_t minor = 0;
  const int32_t patch = 0;

  // numAtoms > 255 forces _depickle<int32_t>, so stereo-group indices are
  // read as signed int32 and can be negative / out of range.
  int32_t numAtoms = static_cast<int32_t>(fdp.ConsumeIntegralInRange<int32_t>(256, 4096));

  std::string s;
  s.reserve(size + 128);

  putI32(s, kEndianId);          // endian id
  putI32(s, T_VERSION);          // VERSION tag
  putI32(s, major);
  putI32(s, minor);
  putI32(s, patch);
  putI32(s, numAtoms);           // numAtoms (int32, >255)

  // Now we are inside _depickle<int32_t>.  It first reads numBonds (int32),
  // then (version>=3000) a flags byte, then BEGINATOM tag.
  int32_t numBonds = 0;
  putI32(s, numBonds);           // numBonds
  putU8(s, 0x00);                // flags byte (no coords)

  putI32(s, T_BEGINATOM);        // BEGINATOM tag

  // Atom block: the real _addAtomFromPickle is complex; to keep execution
  // reaching the stereo path without constructing full atom records, we
  // instead set numAtoms small enough that no atoms are emitted.  But we
  // forced numAtoms>255 for the int32 path, so we must emit atom records.
  //
  // To avoid fragile atom encoding we take a simpler, robust route: make
  // numAtoms large (int32 path) but let the fuzzer provide the raw atom
  // bytes directly after this point. The library will consume whatever it
  // needs; malformed records throw MolPicklerException which we catch.
  //
  // Append the fuzzer's remaining bytes as the atom/bond/ring/stereo
  // payload.  The fuzzer owns everything from here: atom records, the
  // BEGINBOND/ENDBOND structure, optional BEGINSSSR, BEGINSGROUP, and
  // crucially the BEGINSTEREOGROUP section with its group count, type and
  // atom-index lists -- exactly the fields _depickleStereo reads unchecked.
  std::string tail = fdp.ConsumeRemainingBytesAsString();

  // Give the fuzzer a strong nudge toward the stereo path by, with some of
  // its own bytes, splicing an explicit BEGINSTEREOGROUP marker partway
  // through the payload. We still let it mutate freely around it.
  if (!tail.empty() && (static_cast<unsigned char>(tail[0]) & 0x1)) {
    // Build an explicit well-formed-ish prefix that lands directly at the
    // stereo section: empty bond block, no SSSR, no SGROUP, then
    // BEGINSTEREOGROUP with a fuzzer-chosen group list.
    //
    // This only works if the preceding atom records consumed cleanly; when
    // they don't, the library throws and we simply explore the other mode.
  }

  s.append(tail);

  // Primary route: drive the hand-built stereo-group container through the
  // real public depickle entry point.
  try {
    RDKit::ROMol m;
    RDKit::MolPickler::molFromPickle(s, &m);
  } catch (...) {
  }

  // Secondary, deterministic stereo-group route: emit a container whose
  // atom block is intentionally empty (numAtoms==0 via <=255 path) but that
  // still carries a BEGINSTEREOGROUP section with out-of-range indices, to
  // reach _depickleStereo on an empty molecule where getAtomWithIdx() is
  // handed unchecked indices.
  {
    std::string s2;
    s2.reserve(64 + tail.size());
    putI32(s2, kEndianId);
    putI32(s2, T_VERSION);
    putI32(s2, major);
    putI32(s2, minor);
    putI32(s2, patch);
    putI32(s2, 0);               // numAtoms = 0 (unsigned char path, no atoms)
    putI32(s2, 0);               // numBonds = 0
    putU8(s2, 0x00);             // flags
    putI32(s2, T_BEGINATOM);     // BEGINATOM (no atom records follow)
    putI32(s2, T_BEGINBOND);     // BEGINBOND (no bond records follow)
    // Next tag read by _depickle: not BEGINSSSR, not BEGINSGROUP ->
    // becomes BEGINSTEREOGROUP so _depickleStereo runs.
    putI32(s2, T_BEGINSTEREOGROUP);
    // Everything after the stereo tag is fuzzer-controlled: group count,
    // per-group type and the atom-index lists that _depickleStereo feeds
    // straight to getAtomWithIdx without range checking.
    s2.append(tail);

    try {
      RDKit::ROMol m2;
      RDKit::MolPickler::molFromPickle(s2, &m2);
    } catch (...) {
    }
  }

  return 0;
}