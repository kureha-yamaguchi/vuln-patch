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

// Pickler constants mirrored from MolPickler.h enum Tags / endianId.
// endianId == 0xDEADBEEF (from the PoC first bytes: ef be ad de).
// We rebuild the container ourselves so the fuzzer starts inside the
// version>=7000 dialect that reaches the getBondBetweenAtoms branch.

namespace {

// Tag values from RDKit::MolPickler::Tags enumeration (stable wire format).
// VERSION = 10, BEGINATOM = 11, ENDATOM = 12, BEGINBOND = 13, ENDBOND = 14,
// BEGINSSSR = 17, ENDSSSR = 18, ENDMOL = 0 ... We only need the handful used
// by the reader branches that we drive. These are the on-disk integer tags.
enum : int32_t {
  TAG_VERSION   = 10,
  TAG_BEGINATOM = 11,
  TAG_ENDATOM   = 12,
  TAG_BEGINBOND = 13,
  TAG_ENDBOND   = 14,
  TAG_BEGINSSSR = 17,
  TAG_ENDMOL    = 0
};

constexpr int32_t kEndianId = 0xDEADBEEF;

inline void putI32(std::string &s, int32_t v) {
  s.append(reinterpret_cast<const char *>(&v), sizeof(v));
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  FuzzedDataProvider fdp(data, size);

  // Carve the controlling fields explicitly, giving the fuzzer the full range.
  // numRings and per-ring ringSize / atom indices are the unchecked
  // stream-derived counts that _addRingInfoFromPickle trusts.
  const int32_t numRings = fdp.ConsumeIntegral<int32_t>();

  // Build a pickle container that forces the version>=7000 ring-reading
  // branch (bonds derived from atom pairs via getBondBetweenAtoms).
  std::string pk;
  pk.reserve(size + 64);

  // ---- molFromPickle header ----
  putI32(pk, kEndianId);        // endian ID
  putI32(pk, TAG_VERSION);      // VERSION tag
  // major/minor/patch -> combined version = 1000*major + 10*minor + patch.
  // Need majorVersion(combined) >= 7000 so pick major=7, minor=0, patch=0.
  putI32(pk, 7);                // majorVersion
  putI32(pk, 0);                // minorVersion
  putI32(pk, 0);                // patchVersion
  // numAtoms > 255 selects _depickle<int32_t> (T = int32_t).
  // We declare a modest atom count so the per-atom loop stays cheap, but
  // the ring-reader will index atoms[] beyond this -> OOB / null-deref.
  const int32_t declaredAtoms = 256 + static_cast<int32_t>(fdp.ConsumeIntegralInRange<uint8_t>(0, 8));
  putI32(pk, declaredAtoms);    // numAtoms (int32_t T)

  // ---- _depickle body ----
  // numBonds (int32_t). Keep it zero to skip heavy bond parsing; the
  // version>=7000 ring branch derives bonds from atom pairs anyway.
  putI32(pk, 0);                // numBonds

  // version >= 3000 => read a coords flag byte. Clear top bit (no coords).
  pk.push_back(static_cast<char>(0x00));

  // BEGINATOM tag expected.
  putI32(pk, TAG_BEGINATOM);

  // Atom records are consumed by _addAtomFromPickle<int32_t>; parsing those
  // correctly for a large declaredAtoms is complex and not our target.
  // Instead we let the fuzzer provide raw atom-section bytes and rely on the
  // reader throwing (caught below) OR, when declaredAtoms is small, on it
  // succeeding. To maximise the chance of reaching the ring branch we keep
  // declaredAtoms small-ish (256..264) and splice fuzz bytes for the atoms.
  //
  // Rather than attempt to encode valid atom records (fragile across
  // versions), route via the real constructor and let the library parse.
  // The fuzzer's mutation of the spliced payload will discover the atom
  // encoding that lets execution fall through to BEGINSSSR.
  std::string atomPayload = fdp.ConsumeBytesAsString(fdp.ConsumeIntegralInRange<size_t>(0, 512));
  pk += atomPayload;

  putI32(pk, TAG_ENDATOM);

  // BEGINBOND tag expected (numBonds==0 so no bond records).
  putI32(pk, TAG_BEGINBOND);
  putI32(pk, TAG_ENDBOND);

  // BEGINSSSR -> _addRingInfoFromPickle<int32_t>(ss, mol, version, directMap).
  putI32(pk, TAG_BEGINSSSR);

  // numRings (T = int32_t) read directly from stream, unvalidated.
  putI32(pk, numRings);

  // Emit ring records. For each ring: ringSize (int32_t) then ringSize atom
  // index values (int32_t each). The version>=7000 branch then calls
  // getBondBetweenAtoms(atoms[j-1], atoms[j]) on these unchecked indices.
  int ringsToEmit = numRings;
  if (ringsToEmit < 0) ringsToEmit = 0;
  if (ringsToEmit > 64) ringsToEmit = 64;  // keep per-input work bounded
  for (int r = 0; r < ringsToEmit && fdp.remaining_bytes() > 0; ++r) {
    int32_t ringSize = fdp.ConsumeIntegral<int32_t>();
    putI32(pk, ringSize);
    int emit = ringSize;
    if (emit < 0) emit = 0;
    if (emit > 128) emit = 128;  // bound the atom-index list we materialise
    for (int j = 0; j < emit; ++j) {
      // Atom indices straight from the fuzzer: may exceed declaredAtoms,
      // be negative, or form pairs with no bond between them -> null deref
      // in getBondBetweenAtoms or OOB access into atoms[].
      int32_t idx = fdp.ConsumeIntegral<int32_t>();
      putI32(pk, idx);
    }
  }

  // Terminate the molecule.
  putI32(pk, TAG_ENDMOL);

  // Route in through the public ROMol(const std::string&) constructor, which
  // internally calls MolPickler::molFromPickle -> _depickle ->
  // _addRingInfoFromPickle. This is a public entry point not used by the
  // prior harnesses (which call molFromPickle directly).
  try {
    RDKit::ROMol mol(pk);
    (void)mol;
  } catch (...) {
    return 0;
  }

  return 0;
}