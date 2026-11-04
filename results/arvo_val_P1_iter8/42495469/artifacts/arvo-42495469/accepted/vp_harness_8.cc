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

// Route H6: force molFromPickle down the _depickleV1 branch.
//
// molFromPickle reads (all int32, in order):
//   [0..3]   endianId
//   [4..7]   VERSION tag
//   [8..11]  majorVersion
//   [12..15] minorVersion
//   [16..19] patchVersion
// then computes majorVersion = 1000*major + 10*minor + patch;
// if (majorVersion == 1) _depickleV1(ss, mol);
//
// To reach _depickleV1 we need major=0, minor=0, patch=1.
// We keep the reference harness's bytes->string->molFromPickle mapping
// (the anchor), but overwrite only the version-triple fields so the
// legacy V1 parser is exercised with fuzzer-controlled record bytes.

static void writeI32LE(std::string &s, size_t off, int32_t v) {
  if (off + 4 > s.size()) {
    return;
  }
  s[off + 0] = static_cast<char>(v & 0xff);
  s[off + 1] = static_cast<char>((v >> 8) & 0xff);
  s[off + 2] = static_cast<char>((v >> 16) & 0xff);
  s[off + 3] = static_cast<char>((v >> 24) & 0xff);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  FuzzedDataProvider fdp(data, size);

  // Keep the anchor's mapping: the remaining bytes become the pickle string.
  std::string serializedMolString = fdp.ConsumeRemainingBytesAsString();

  // --- Route 1: the V1 dialect (the under-fuzzed branch) ---------------
  // Splice a fixed version triple (0,0,1) into the header so molFromPickle
  // computes majorVersion==1 and dispatches to _depickleV1. The endianId and
  // VERSION tag fields are left as the fuzzer supplied them so libFuzzer can
  // still discover the correct magic from mutating the seed PoC (whose first
  // bytes are the real endianId 0xdeadbeef). Everything after the header is
  // the V1 record body, fully fuzzer-controlled.
  if (serializedMolString.size() >= 20) {
    std::string v1 = serializedMolString;
    // major @ [8], minor @ [12], patch @ [16]
    writeI32LE(v1, 8, 0);
    writeI32LE(v1, 12, 0);
    writeI32LE(v1, 16, 1);

    try {
      RDKit::ROMol result;
      RDKit::MolPickler::molFromPickle(v1, result);
    } catch (...) {
      // library-reported bad pickle etc. -- not a finding.
    }
  }

  // --- Route 2: the raw anchor, unmodified -----------------------------
  // Drive the original bytes through molFromPickle as the reference harness
  // does, so the recorded PoC remains a valid seed and its own path is still
  // exercised on the fixed build.
  try {
    RDKit::ROMol result;
    RDKit::MolPickler::molFromPickle(serializedMolString, result);
  } catch (...) {
  }

  return 0;
}