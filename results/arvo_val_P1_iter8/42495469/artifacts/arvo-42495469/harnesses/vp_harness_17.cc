#include <fuzzer/FuzzedDataProvider.h>

#include <memory>
#include <sstream>
#include <string>

#include <GraphMol/MolPickler.h>
#include <GraphMol/RingInfo.h>
#include <GraphMol/ROMol.h>

// Pickle format constants mirrored from MolPickler for header construction.
// We only emit the fixed scaffold bytes and splice fuzzer-controlled bytes
// into the fields that matter; the library does all parsing itself.

static void putInt32(std::string &s, int32_t v) {
  s.append(reinterpret_cast<const char *>(&v), sizeof(v));
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  FuzzedDataProvider fdp(data, size);

  // ---- Route A (anchor): drive the recorded PoC straight through the
  // public molFromPickle entry point, exactly as the reference harness does.
  // This keeps the PoC's byte-to-API mapping intact so it remains a valid
  // seed and still reaches _addRingInfoFromPickle -> RingInfo::addRing.
  {
    std::string serialized(reinterpret_cast<const char *>(data), size);
    try {
      RDKit::ROMol result;
      RDKit::MolPickler::molFromPickle(serialized, result);
    } catch (...) {
    }
  }

  // ---- Route B (new route): build a minimal but well-formed pickle
  // container in-harness, carving the ring-info fields (numRings, ringSize,
  // atom/bond index values) out of the fuzz bytes and giving the fuzzer the
  // full range. Everything flows through the real public molFromPickle API,
  // so the out-of-range indices are supplied via the pickle reader
  // (_addRingInfoFromPickle), NOT by the harness calling addRing directly.
  // That is the distinction between library-defect and harness-misuse.
  {
    // Endian id and tags taken from MolPickler's known constant layout.
    // endianId is the magic 0xDEADBEEF seen in the PoC first bytes.
    const int32_t kEndianId = static_cast<int32_t>(0xDEADBEEF);
    // VERSION tag value (first 4 bytes after endian) — PoC shows 0.
    const int32_t kVersionTag = 0;

    // Pick a small molecule size and version via fuzz bytes.
    // numAtoms > 255 selects the int32_t _depickle<T> path (same as PoC).
    int32_t numAtoms = 256 + (fdp.ConsumeIntegralInRange<int>(0, 4));
    int32_t numBonds = 0;

    // Version numbers: keep them "reasonable" so molFromPickle does not
    // reject them, but let the fuzzer flip the branch (version<7000 etc).
    int32_t majorV = fdp.ConsumeIntegralInRange<int32_t>(2, 15);
    int32_t minorV = fdp.ConsumeIntegralInRange<int32_t>(0, 9);
    int32_t patchV = fdp.ConsumeIntegralInRange<int32_t>(0, 9);

    // Ring-info controlled fields — fuzzer owns these fully (no clamping).
    int32_t numRings = fdp.ConsumeIntegral<int32_t>();
    int32_t ringSize = fdp.ConsumeIntegral<int32_t>();

    // Build the container.
    std::string pk;
    putInt32(pk, kEndianId);
    putInt32(pk, kVersionTag);
    putInt32(pk, majorV);
    putInt32(pk, minorV);
    putInt32(pk, patchV);
    putInt32(pk, numAtoms);

    // _depickle reads numBonds as int32, then (version>=3000) a flag byte,
    // then expects BEGINATOM / BEGINBOND / BEGINSSSR tags etc. The remaining
    // fuzz bytes become the body the library parses; mutation will discover
    // valid atom/bond/ring record layouts. We simply append the remaining
    // bytes so the fuzzer can steer the reader into the ring-info branch
    // where ringSize and the per-ring indices are read unchecked.
    putInt32(pk, numBonds);

    std::string body = fdp.ConsumeRemainingBytesAsString();
    pk.append(body);

    // Also splice the explicitly carved ring fields at the tail so the
    // fuzzer has a direct handle on numRings / ringSize magnitude; the
    // reader interprets the stream positionally, mutation aligns them.
    putInt32(pk, numRings);
    putInt32(pk, ringSize);

    try {
      RDKit::ROMol result;
      RDKit::MolPickler::molFromPickle(pk, result);
    } catch (...) {
    }
  }

  return 0;
}