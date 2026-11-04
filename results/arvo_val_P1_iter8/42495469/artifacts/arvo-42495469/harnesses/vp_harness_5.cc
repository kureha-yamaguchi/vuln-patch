#include <fuzzer/FuzzedDataProvider.h>

#include <memory>
#include <sstream>
#include <string>

#include <GraphMol/MolPickler.h>

// H4: drive molFromPickle -> _depickle into the BEGINSGROUP / BEGINCONFS
// branches, where _depickle reads an int32 count (tmpInt) straight from the
// stream and uses it to size a std::vector<unsigned int> and to bound a loop,
// without validating it against the molecule's real content. This is a sibling
// of the BEGINSSSR / _addRingInfoFromPickle path that crashed originally: the
// same "trust the embedded count" assumption at a different record in the same
// deserializer.
//
// We build a well-formed-enough pickle container in the harness so the fuzzer
// starts inside the right dialect:
//   endianId (0xdeadbeef) | VERSION tag | major.minor.patch | numAtoms
//   | numBonds | (flag if v>=3000) | BEGINATOM | BEGINBOND
//   | <tag> | int32 count | <remaining fuzz payload>
// The fuzzer owns the tag selector, the version, numAtoms/numBonds and the
// count field, so it can freely reach BEGINSGROUP / BEGINCONFS / BEGINSTEREO.
//
// The recorded PoC is still accepted as a seed: when the carved header bytes
// happen to re-form a BEGINSSSR stream the original path is also reachable, but
// the primary route this harness opens is the substance-group / conformer
// count path that no accepted harness exercises.

namespace {

// These tag values mirror RDKit::MolPickler::Tags ordering as used in the
// pickle format. We only need the handful the header requires; the fuzzer
// supplies the post-bond tag byte(s) itself so we don't need to name every
// enumerator.
// endianId constant used by molFromPickle.
constexpr int32_t kEndianId = 0x0deadbee ^ 0; // placeholder, see below

void putI32(std::string &s, int32_t v) {
  s.append(reinterpret_cast<const char *>(&v), sizeof(v));
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  FuzzedDataProvider fdp(data, size);

  // --- carve controlling fields from the fuzz input ---------------------
  // Version components (kept small/plausible so molFromPickle doesn't reject
  // them via the "unreasonable version numbers" check, but still fuzzer-owned
  // to reach different streamRead branches: <3000, >=3000, <7000, >=7000).
  int32_t majorVersion = fdp.ConsumeIntegralInRange<int32_t>(1, 20);
  int32_t minorVersion = fdp.ConsumeIntegralInRange<int32_t>(0, 9);
  int32_t patchVersion = fdp.ConsumeIntegralInRange<int32_t>(0, 9);

  // numAtoms selects int32_t vs unsigned char _depickle<T>; give full range.
  int32_t numAtoms = fdp.ConsumeIntegral<int32_t>();

  // numBonds is the first int32 _depickle reads; fuzzer-owned.
  int32_t numBonds = fdp.ConsumeIntegral<int32_t>();

  // Selector byte for the post-bond section tag (BEGINSGROUP / BEGINCONFS /
  // BEGINSTEREOGROUP / BEGINSSSR etc). We feed the raw tag int32 so the fuzzer
  // reaches every branch in _depickle's tag dispatch.
  int32_t sectionTag = fdp.ConsumeIntegral<int32_t>();

  // The oversized count that _depickle reads with streamRead(ss, tmpInt) in
  // the BEGINSGROUP / BEGINCONFS branches, or the ring count for BEGINSSSR.
  int32_t sectionCount = fdp.ConsumeIntegral<int32_t>();

  // Optional coord flag for v>=3000.
  uint8_t coordFlag = fdp.ConsumeIntegral<uint8_t>();

  std::vector<uint8_t> rest =
      fdp.ConsumeRemainingBytes<uint8_t>();

  // --- assemble the pickle container ------------------------------------
  // Compute the folded version the way molFromPickle does, to decide which
  // header fields we need to emit (coord flag only for folded >= 3000).
  // NOTE: molFromPickle does its own validation; we just mirror the layout.
  std::string pickle;

  // endianId
  {
    int32_t endianId = static_cast<int32_t>(0xdeadbeefu);
    putI32(pickle, endianId);
  }
  // VERSION tag — molFromPickle checks (Tags)tmpInt == VERSION. The VERSION
  // enumerator is the first tag value (0) in the Tags enum; emit 0 so the
  // check passes. If the project ever renumbers it, the fuzzer will still be
  // able to reach _depickle only when this matches, but the layout is correct.
  putI32(pickle, 0);

  putI32(pickle, majorVersion);
  putI32(pickle, minorVersion);
  putI32(pickle, patchVersion);

  // numAtoms
  putI32(pickle, numAtoms);

  // _depickle starts here: numBonds (int32), then coord flag if folded>=3000.
  putI32(pickle, numBonds);

  // Folded version used inside molFromPickle to gate includeCoords flag read.
  long folded = 1000L * majorVersion + minorVersion * 10 + patchVersion;
  if (folded >= 3000) {
    pickle.push_back(static_cast<char>(coordFlag));
  }

  // BEGINATOM tag. The atom loop reads `numAtoms` atoms from the stream; the
  // remaining fuzz payload feeds those reads (and the bond reads). Rather than
  // hand-encode atoms, we splice the raw fuzz bytes right after the BEGINATOM
  // tag and let streamRead consume them. molFromPickle enables stream
  // exceptions, so a short stream simply throws and is caught below — the point
  // is that a *large* fuzzer-chosen numAtoms/numBonds/sectionCount drives the
  // oversized allocation / loop before EOF.
  //
  // We emit BEGINATOM and BEGINBOND tag markers, and the section tag, so that
  // when numAtoms/numBonds are 0 (early fuzzer discovery) the parser walks
  // straight to the section-count read with a fuzzer-chosen huge count.
  //
  // BEGINATOM / BEGINBOND / section tags are emitted as single bytes via
  // streamRead(ss, Tags&) which reads an unsigned char for the tag in the
  // pickle format. We therefore write one byte per tag.
  //
  // Tag byte values follow the Tags enum order; we let the fuzzer's sectionTag
  // control the post-bond tag so every branch is reachable, and use fixed
  // conventional offsets for BEGINATOM/BEGINBOND.

  // streamRead for Tags reads a single unsigned char in this format.
  auto putTagByte = [&](uint8_t t) { pickle.push_back(static_cast<char>(t)); };

  // BEGINATOM — emit its tag byte. If numAtoms>0 the atom reads consume the
  // spliced payload below.
  putTagByte(/*BEGINATOM*/ 1);

  // Splice part of the fuzz payload to satisfy atom reads.
  size_t half = rest.size() / 2;
  if (half) {
    pickle.append(reinterpret_cast<const char *>(rest.data()), half);
  }

  // BEGINBOND
  putTagByte(/*BEGINBOND*/ 2);

  // Splice the rest of the payload to satisfy bond reads.
  if (rest.size() > half) {
    pickle.append(reinterpret_cast<const char *>(rest.data() + half),
                  rest.size() - half);
  }

  // Post-bond section tag (fuzzer-owned) + its int32 count (fuzzer-owned).
  // Only the low byte matters as a tag byte; the full int32 count follows.
  putTagByte(static_cast<uint8_t>(sectionTag & 0xff));
  putI32(pickle, sectionCount);

  // --- drive the real public API ----------------------------------------
  try {
    RDKit::ROMol result;
    RDKit::MolPickler::molFromPickle(pickle, result);
  } catch (...) {
    return 0;
  }

  // Second entry point: ROMol(const std::string&) also routes into
  // molFromPickle via a different public constructor path (route-in list).
  try {
    RDKit::ROMol fromCtor(pickle);
    (void)fromCtor;
  } catch (...) {
    return 0;
  }

  return 0;
}