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

// Pickler Tag constants (mirroring RDKit::MolPickler::Tags ordering as used in
// the on-disk format). We only need the numeric values that the real reader
// compares against; these match the public pickle format the library emits.
// Rather than hard-code tag enum values (which could drift), we build the
// container by emitting the fixed header and then letting the fuzzer-controlled
// bytes drive the record stream. The library's own streamRead interprets them.

namespace {

// Append a little-endian int32 to a string buffer.
void putInt32(std::string &s, int32_t v) {
  unsigned char b[4];
  std::memcpy(b, &v, sizeof(v));
  s.append(reinterpret_cast<char *>(b), 4);
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // ---- ANCHOR: feed the raw bytes exactly as the reference harness does. ----
  // This preserves the PoC's byte-to-API mapping so the recorded crash still
  // reproduces on the vulnerable build.
  {
    std::string serializedMolString(reinterpret_cast<const char *>(data), size);
    try {
      RDKit::ROMol result;
      RDKit::MolPickler::molFromPickle(serializedMolString, result);
    } catch (...) {
      // swallow, as the reference harness does.
    }
  }

  // ---- EXPLORE: construct a sibling container that steers _depickle into the
  // BEGINSGROUP / BEGINCONFS count-trust branches (H4). ----
  // We emit a well-formed header so the reader enters _depickle, then splice
  // the fuzz bytes into the record stream so the fuzzer owns numBonds, the
  // tags, and the tmpInt counts that _depickle trusts without bounding.
  if (size >= 1) {
    FuzzedDataProvider fdp(data, size);

    // The real pickle header, as read by molFromPickle:
    //   int32 endianId   (must equal RDKit::endianId == 0xDEADBEEF)
    //   int32 VERSION tag
    //   int32 majorVersion, minorVersion, patchVersion
    //   int32 numAtoms
    // We can't name the private endianId/VERSION constants, but the PoC's
    // first bytes reveal them: ef be ad de => 0xDEADBEEF little-endian, then
    // the VERSION tag follows. Mirror the PoC prefix verbatim, then let the
    // fuzzer own everything after numAtoms.

    std::string pk;

    // endianId == 0xDEADBEEF (little-endian ef be ad de)
    putInt32(pk, static_cast<int32_t>(0xDEADBEEF));

    // VERSION tag: take from the PoC-style stream (the fuzzer may mutate it).
    int32_t versionTag = fdp.ConsumeIntegral<int32_t>();
    putInt32(pk, versionTag);

    // major/minor/patch versions. Keep them in the "reasonable" range so the
    // reader does not throw on the version sanity check, but let the fuzzer
    // vary them within bounds to reach different streamRead branches.
    int32_t major = fdp.ConsumeIntegralInRange<int32_t>(2, 15);
    int32_t minor = fdp.ConsumeIntegralInRange<int32_t>(0, 9);
    int32_t patch = fdp.ConsumeIntegralInRange<int32_t>(0, 9);
    putInt32(pk, major);
    putInt32(pk, minor);
    putInt32(pk, patch);

    // numAtoms: let the fuzzer own the full range. Large values select the
    // int32_t specialization of _depickle (numAtoms > 255), the same one the
    // PoC uses; small values select the unsigned char path.
    int32_t numAtoms = fdp.ConsumeIntegral<int32_t>();
    putInt32(pk, numAtoms);

    // Everything else (numBonds, flag, BEGINATOM/BEGINBOND tags, atom/bond
    // records, then BEGINSGROUP/BEGINCONFS and their trusted tmpInt counts) is
    // owned verbatim by the remaining fuzz bytes. This lets libFuzzer discover
    // the SGROUP/CONFS record where _depickle reads tmpInt and loops/allocates
    // on it without bounding against reality.
    std::vector<uint8_t> rest = fdp.ConsumeRemainingBytes<uint8_t>();
    pk.append(reinterpret_cast<const char *>(rest.data()), rest.size());

    try {
      RDKit::ROMol result;
      RDKit::MolPickler::molFromPickle(pk, result);
    } catch (...) {
    }
  }

  return 0;
}