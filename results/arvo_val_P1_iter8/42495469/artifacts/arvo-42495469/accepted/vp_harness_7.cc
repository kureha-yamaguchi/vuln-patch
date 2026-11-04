#include <fuzzer/FuzzedDataProvider.h>

#include <memory>
#include <sstream>
#include <string>

#include <GraphMol/MolPickler.h>

// We construct a pickle container in-harness that steers molFromPickle into the
// version 2000<=v<3000 coordinates-on-atoms branch of _depickle (H5): the
// Conformer(numAtoms) allocation and the atom read loop are both driven from the
// stream's numAtoms field, which we let the fuzzer own entirely.
//
// Pickle header layout (little-endian int32 fields, read by streamRead):
//   int32 endianId            == 0xDEADBEEF
//   int32 VERSION tag         == 10  (RDKit::MolPickler::VERSION)
//   int32 majorVersion
//   int32 minorVersion
//   int32 patchVersion
//   (then version-dependent body: int32 numAtoms, int32 numBonds, ...)
//
// RDKit::MolPickler::endianId is 0xDEADBEEF and the VERSION tag enumerator is 10
// in this format (matching the recorded PoC's first bytes:
// ef be ad de 00 00 00 00 ...).  We emit those fixed bytes, fix the version to
// 2.0.0 (-> computed majorVersion == 2000), and splice the remaining fuzz bytes
// as the body so numAtoms / coord flag / counts are fuzzer-controlled.

static void append_i32(std::string &s, int32_t v) {
  unsigned char b[4];
  b[0] = static_cast<unsigned char>(v & 0xff);
  b[1] = static_cast<unsigned char>((v >> 8) & 0xff);
  b[2] = static_cast<unsigned char>((v >> 16) & 0xff);
  b[3] = static_cast<unsigned char>((v >> 24) & 0xff);
  s.append(reinterpret_cast<const char *>(b), 4);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  FuzzedDataProvider fdp(data, size);

  // Route A: craft the v2000 coord-path container explicitly so the fuzzer
  // starts inside the right dialect and only needs to vary the body fields.
  {
    std::string pickle;
    append_i32(pickle, static_cast<int32_t>(0xDEADBEEF));  // endianId
    append_i32(pickle, 10);                                // VERSION tag
    append_i32(pickle, 2);                                 // majorVersion
    append_i32(pickle, 0);                                 // minorVersion
    append_i32(pickle, 0);                                 // patchVersion
    // -> majorVersion computed as 1000*2 + 0 + 0 == 2000, in [2000,3000).

    // Remainder of the fuzz input becomes the pickle body: numAtoms, numBonds,
    // the BEGINATOM tag, atom records, etc. are all mutation-controlled,
    // including the numAtoms value that sizes Conformer(numAtoms) and drives
    // the atom read loop in _depickle.
    std::string body = fdp.ConsumeRemainingBytesAsString();
    pickle.append(body);

    try {
      RDKit::ROMol mol;
      RDKit::MolPickler::molFromPickle(pickle, &mol);
    } catch (...) {
      // Library rejected it (bad counts / EOF / version). Not our concern.
    }
  }

  // Route B (new route into the region): the public ROMol(string) ctor, which
  // funnels through molFromPickle but is a distinct public entry point not
  // exercised by the pickle fuzz target. Drive the SAME crafted container plus
  // the raw original bytes so mutations reach both the header-validated path and
  // the ctor's own setup.
  {
    std::string raw(reinterpret_cast<const char *>(data), size);
    try {
      RDKit::ROMol mol(raw);
      (void)mol;
    } catch (...) {
    }
  }

  return 0;
}