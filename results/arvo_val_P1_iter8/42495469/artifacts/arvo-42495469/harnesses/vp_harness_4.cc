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
#include <GraphMol/ROMol.h>

// Pickle tag values (from MolPickler::Tags enum, stable serialization constants).
// We only need the numeric values that the depickler compares against; these are
// part of the on-disk format and are read via streamRead as int32 tags.
// endianId and VERSION are the first two int32 fields molFromPickle validates.

namespace {

// Known constants from the RDKit pickle format (serialization is stable).
static const int32_t kEndianId = 0xDEADBEEF;   // "ef be ad de" little-endian
static const int32_t kVersionTag = 10;         // Tags::VERSION

// Tag ordinals as emitted on the wire. These match the enum ordering used by
// the pickler's streamRead(ss, Tags, version) path. We carve the *counts* from
// the fuzzer but keep the structural tags fixed so we land in the target branch.
// BEGINATOM / BEGINBOND / BEGINSSSR / BEGINSGROUP / BEGINCONFS etc. are written
// as 32-bit values in older formats and as unsigned char in newer ones; we use
// the version<3000 path where many tags are 32-bit-ish — but to be robust we
// let the fuzzer supply the raw tag bytes for the post-bond record.

template <typename T>
void putLE(std::string &s, T v) {
  unsigned char buf[sizeof(T)];
  std::memcpy(buf, &v, sizeof(T));
  s.append(reinterpret_cast<const char *>(buf), sizeof(T));
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  FuzzedDataProvider fdp(data, size);

  // --- Carve controlling fields explicitly, give the fuzzer the full range ---

  // Version numbers: pick values that keep us in a reasonable (non-V1, non-7000)
  // depickle branch so we reach the SGROUP/CONFS record reading. We let the
  // fuzzer nudge the minor/patch so it can explore version-dependent streamRead.
  int32_t majorVersion = 0;  // force <1000 so combined version stays small
  int32_t minorVersion = fdp.ConsumeIntegralInRange<int32_t>(0, 11);
  int32_t patchVersion = fdp.ConsumeIntegralInRange<int32_t>(0, 9);
  // combined = 1000*major + 10*minor + patch ; with major=0 this is small (<3000)
  // which selects the version<3000 branch (no coord flag read, 32-bit-ish tags).

  // numAtoms selects int32_t vs unsigned char _depickle<T>. Give full range.
  int32_t numAtoms = fdp.ConsumeIntegral<int32_t>();

  // numBonds (first int32 inside _depickle). Full range.
  int32_t numBonds = fdp.ConsumeIntegral<int32_t>();

  // The post-bond record tag the fuzzer gets to pick: we bias toward the
  // SGROUP / CONFS / STEREOGROUP tags so the count-trust loop is exercised, but
  // leave it under fuzzer control so mutations reach other branches too.
  int32_t recordTag = fdp.ConsumeIntegral<int32_t>();

  // The attacker-controlled COUNT read right after the record tag
  // (tmpInt for SGROUP/CONFS loop sizing). Full 32-bit range, UNCLAMPED.
  int32_t recordCount = fdp.ConsumeIntegral<int32_t>();

  // Build the pickle container with fixed header + spliced fields.
  std::string pkl;

  // Header
  putLE<int32_t>(pkl, kEndianId);
  putLE<int32_t>(pkl, kVersionTag);
  putLE<int32_t>(pkl, majorVersion);
  putLE<int32_t>(pkl, minorVersion);
  putLE<int32_t>(pkl, patchVersion);

  // numAtoms (read in molFromPickle, drives T selection and _depickle loop)
  putLE<int32_t>(pkl, numAtoms);

  // --- now inside _depickle ---
  // numBonds (first int32)
  putLE<int32_t>(pkl, numBonds);

  // We do NOT emit a coord flag: with combined version < 3000 _depickle does not
  // read one. Next it reads the BEGINATOM tag. We append the remaining fuzz bytes
  // which include the record tag and count we carved, plus free-form payload for
  // the atom/bond readers and the SGROUP/CONFS body.
  //
  // Rather than hand-roll valid atom/bond encodings (which are complex), we give
  // the fuzzer a head start by emitting our carved tag/count, then let the
  // remaining bytes feed the stream. The depickler's own streamRead of the
  // BEGINATOM tag will consume the next bytes; the fuzzer's mutations (seeded
  // with the real PoC which carries a valid atom/bond block) will discover valid
  // framings that let it reach the SGROUP/CONFS count loop.

  // Splice the record tag and its trusted count directly into the stream so a
  // fuzzer starting from scratch lands on the count-trust site; when the PoC's
  // real atom/bond block is present ahead of these bytes, these become part of
  // the later record stream.
  putLE<int32_t>(pkl, recordTag);
  putLE<int32_t>(pkl, recordCount);

  // Append the rest of the fuzzer bytes verbatim as the free-form payload tail
  // (atom records, bond records, sgroup/conformer bodies, properties, ENDMOL).
  std::vector<uint8_t> rest = fdp.ConsumeRemainingBytes();
  pkl.append(reinterpret_cast<const char *>(rest.data()), rest.size());

  // --- Route A: public string-constructor entry point (ROMol(const string&)) ---
  // This is a public API not driven by the accepted harnesses' molFromPickle
  // string overload; it internally calls MolPickler::molFromPickle but via a
  // distinct construction path (RDProps init, RWMol teardown on throw).
  try {
    RDKit::ROMol molFromCtor(pkl);
    // Touch the result so the compiler keeps the construction and the mol is
    // fully built before teardown.
    (void)molFromCtor.getNumAtoms();
  } catch (...) {
    // Library rejected it (bad format / unreasonable version); fine.
  }

  // --- Route B: the reference mapping, so the recorded PoC still anchors ---
  // Same bytes, driven through the molFromPickle(string, ROMol&) overload the
  // reference harness uses, which keeps the PoC a valid seed for this harness.
  try {
    RDKit::ROMol result;
    RDKit::MolPickler::molFromPickle(pkl, result);
    (void)result.getNumBonds();
  } catch (...) {
  }

  return 0;
}