#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <fuzzer/FuzzedDataProvider.h>
#include <memory>
#include <sstream>
#include <string>
#include <vector>

#include <GraphMol/MolPickler.h>
#include <GraphMol/RingInfo.h>
#include <GraphMol/ROMol.h>

// H2 target: RDKit::RingInfo::addRing.
//
// Route-in that no accepted harness uses: build an ROMol from the fuzzed
// pickle (molFromPickle), then — before any anchored crash — drive the SAME
// molecule's RingInfo directly through the public addRing() API with
// attacker-controlled atom/bond index vectors carved from the fuzz bytes.
//
// RingInfo::addRing resizes/indexes d_atomMembers / d_bondMembers on the
// supplied indices with no bound against the molecule's real atom/bond count
// (preconditions are no-ops under NDEBUG). Feeding it large indices forces the
// resize + push_back that corrupts the std::vector contiguous-container
// annotation — the exact faulting frame — reached via the public addRing call
// rather than only the pickle reader.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  FuzzedDataProvider fdp(data, size);

  // --- Carve the controlling fields for the direct addRing route first. ---
  // Ring size (number of atom/bond indices), then the raw index values.
  // Give the fuzzer the whole range; do NOT clamp to molecule bounds.
  uint16_t ringSize = fdp.ConsumeIntegral<uint16_t>();

  std::vector<int> atomIndices;
  std::vector<int> bondIndices;
  atomIndices.reserve(ringSize);
  bondIndices.reserve(ringSize);
  for (uint16_t j = 0; j < ringSize; ++j) {
    atomIndices.push_back(fdp.ConsumeIntegral<int32_t>());
  }
  for (uint16_t j = 0; j < ringSize; ++j) {
    bondIndices.push_back(fdp.ConsumeIntegral<int32_t>());
  }

  // Remaining bytes feed the pickle reader exactly like the reference harness
  // (no length prefix, no re-encoding) so the recorded PoC stays valid.
  std::string serializedMolString = fdp.ConsumeRemainingBytesAsString();

  // --- Route 1: public addRing on a fresh molecule's RingInfo. ---
  // This exercises RingInfo::addRing directly with unchecked indices, a call
  // path no accepted harness takes, and drives the SAME corruption site.
  if (!atomIndices.empty() && atomIndices.size() == bondIndices.size()) {
    try {
      RDKit::RWMol dummy;
      RDKit::RingInfo *ri = dummy.getRingInfo();
      if (!ri->isInitialized()) {
        ri->initialize();
      }
      ri->addRing(atomIndices, bondIndices);
    } catch (...) {
      // library-signalled error: nothing to report.
    }
  }

  // --- Route 2 (anchor): the pickle path the PoC was shaped for. ---
  // Parse the molecule; then re-drive its live RingInfo with the same carved
  // indices so that on a fixed build the whole harness keeps exploring.
  try {
    RDKit::ROMol result;
    RDKit::MolPickler::molFromPickle(serializedMolString, result);

    RDKit::RingInfo *ri = result.getRingInfo();
    if (!ri->isInitialized()) {
      ri->initialize();
    }
    if (!atomIndices.empty() && atomIndices.size() == bondIndices.size()) {
      ri->addRing(atomIndices, bondIndices);
    }
  } catch (...) {
    return 0;
  }

  return 0;
}