#include <fuzzer/FuzzedDataProvider.h>

#include <memory>
#include <sstream>
#include <string>

#include <GraphMol/MolPickler.h>

// H2: RDKit::RingInfo::addRing via the unsigned-char template instantiation.
//
// Root cause: _addRingInfoFromPickle trusts numRings/ringSize and per-ring
// atom/bond index values read from the pickle stream without validating them
// against the molecule's real atom/bond counts. addRing then resizes/indexes
// d_atomMembers/d_bondMembers with those unchecked (possibly negative or
// oversized) indices and copies INT_VECTs sized from ringSize, driving a
// vector reallocation whose ASan annotation bounds become inconsistent.
//
// The recorded PoC exercised the numAtoms>255 (int32_t) template branch.
// This harness steers molFromPickle into the numAtoms<=255 (unsigned char)
// template branch (version<7000), which reaches the SAME addRing with the
// SAME missing validation but via single-byte tmpT reads. We build the outer
// pickle scaffold with fixed magic/version/header bytes and splice fuzz bytes
// into the ring-section fields so the fuzzer owns numRings/ringSize/indices.
//
// The reference harness's byte-to-API mapping (string -> molFromPickle) is
// preserved for the raw path so the recorded PoC remains a valid seed.

namespace {

// Pickle stream tags, mirrored from MolPickler.h ordering (BEGINATOM==first
// tag enumerated there). We only need a handful. These values are the stable
// on-disk constants that the depickler compares against; we emit the tag it
// expects at each step of _depickle for the unsigned-char template path.
//
// We avoid hard-coding integer tag values that could drift: instead of
// fabricating the entire atom/bond machinery (which is fragile), we construct
// a *minimal plausible* pickle header and append the fuzzer's bytes for the
// body. _depickle will consume tags/atoms/bonds from the fuzz-controlled tail,
// and if it reaches BEGINSSSR it drives _addRingInfoFromPickle<unsigned char>
// -> addRing. Letting the fuzzer discover the exact body layout from a crafted
// header keeps the harness robust against tag-value assumptions while still
// starting it inside the pickle dialect.

template <typename T>
void put(std::string &s, T v) {
  s.append(reinterpret_cast<const char *>(&v), sizeof(T));
}

// Build the fixed outer scaffold up to (and including) numAtoms<=255, so the
// unsigned-char template instantiation of _depickle runs. Everything after is
// the fuzz-controlled body.
std::string buildUnsignedCharScaffold(int32_t numAtoms,
                                      int32_t majorV, int32_t minorV,
                                      int32_t patchV) {
  std::string s;
  // endianId is read first and must equal the well-known RDKit magic
  // 0xDEADBEEF (little-endian bytes ef be ad de as seen in the PoC).
  int32_t endianId = static_cast<int32_t>(0xDEADBEEF);
  put<int32_t>(s, endianId);
  // VERSION tag (Tags enum value 0 in the pickle scheme, matching the PoC's
  // "00 00 00 00" after the magic).
  int32_t versionTag = 0;
  put<int32_t>(s, versionTag);
  // major/minor/patch version words. Keep them reasonable (<1000/<100/<100)
  // and such that the computed majorVersion < 7000 to select the version<7000
  // ring branch that reads bonds directly.
  put<int32_t>(s, majorV);
  put<int32_t>(s, minorV);
  put<int32_t>(s, patchV);
  // numAtoms: <=255 forces _depickle<unsigned char>.
  put<int32_t>(s, numAtoms);
  return s;
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  FuzzedDataProvider fdp(data, size);

  // --- Route A (anchor): raw bytes straight to molFromPickle, exactly as the
  // reference harness maps them. This keeps the recorded PoC a valid seed and
  // still re-enters the whole depickle/addRing region through the public API.
  {
    std::string raw(reinterpret_cast<const char *>(data), size);
    try {
      RDKit::ROMol result;
      RDKit::MolPickler::molFromPickle(raw, result);
    } catch (...) {
    }
  }

  // --- Route B (H2 explore): craft an unsigned-char-template pickle scaffold
  // and splice the remaining fuzz bytes as the depickle body, so the fuzzer
  // starts inside the version<7000 / numAtoms<=255 dialect and can steer
  // numRings/ringSize/index fields read inside _addRingInfoFromPickle<uchar>
  // -> addRing. The controlling fields are taken directly from the fuzz input
  // and are NOT clamped to "safe" values.
  {
    // Carve the controlling header fields from the fuzz bytes. numAtoms is
    // forced into the <=255 range to select the unsigned char template, but we
    // deliberately let the full low byte vary (0..255) so the fuzzer explores
    // the whole template-selecting range on that side.
    int32_t numAtoms = fdp.ConsumeIntegralInRange<int32_t>(0, 255);
    // Version words constrained only enough to pass the sanity gate and to
    // keep the computed majorVersion < 7000 (version<7000 ring branch).
    int32_t majorV = fdp.ConsumeIntegralInRange<int32_t>(1, 6);
    int32_t minorV = fdp.ConsumeIntegralInRange<int32_t>(0, 99);
    int32_t patchV = fdp.ConsumeIntegralInRange<int32_t>(0, 99);

    std::string pickle =
        buildUnsignedCharScaffold(numAtoms, majorV, minorV, patchV);

    // Append the rest of the fuzz bytes verbatim as the depickle body. Inside
    // _depickle<unsigned char> this stream supplies numBonds, the atom/bond
    // sections, and (if the fuzzer produces the BEGINSSSR tag) the ring
    // section whose numRings/ringSize/index bytes flow unchecked into
    // addRing. Leaving the body entirely fuzzer-owned lets mutations discover
    // the exact tag layout starting from inside the correct dialect.
    std::string body = fdp.ConsumeRemainingBytesAsString();
    pickle.append(body);

    try {
      RDKit::ROMol result;
      RDKit::MolPickler::molFromPickle(pickle, result);
    } catch (...) {
    }
  }

  return 0;
}