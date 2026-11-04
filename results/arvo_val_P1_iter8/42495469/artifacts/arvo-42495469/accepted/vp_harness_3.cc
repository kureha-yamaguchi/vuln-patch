#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <memory>
#include <sstream>
#include <string>
#include <vector>

#include <GraphMol/MolPickler.h>

namespace {

// Pickle tag values must match RDKit::MolPickler::Tags enum ordering.
// We rely on the public streamRead/streamWrite indirectly by writing raw
// bytes in the exact layout molFromPickle expects. To avoid guessing enum
// values we instead synthesize via the library's own serialization of a
// trivially-constructed molecule, then mutate the ring section.
//
// Simpler and safe: just feed fuzz bytes directly to molFromPickle in two
// framings so the fuzzer can explore version>=7000 ring paths.

void append_i32(std::string &s, int32_t v) {
  s.append(reinterpret_cast<const char *>(&v), sizeof(v));
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size == 0) {
    return 0;
  }

  // ---- ROUTE 1: EXACT reference mapping (anchors the recorded PoC) ----
  // This reproduces the original crash path when the PoC is fed in.
  {
    std::string serializedMolString(reinterpret_cast<const char *>(data), size);
    try {
      RDKit::ROMol result;
      RDKit::MolPickler::molFromPickle(serializedMolString, result);
    } catch (...) {
    }
  }

  // ---- ROUTE 2: synthesize a version>=7000 pickle to drive H3 ----
  // We build the fixed header bytes that make molFromPickle select a
  // version >= 7000 and numAtoms > 255 (int32_t T, directMap), then splice
  // fuzz-controlled bytes into the body (numBonds flag, atom/bond blocks,
  // and especially the BEGINSSSR ring section with ringSize and atom
  // indices). The version>=7000 branch of _addRingInfoFromPickle computes
  // bonds via getBondBetweenAtoms(atoms[j-1], atoms[j]) on UNCHECKED atom
  // indices -- the sibling path we want to interrogate.
  //
  // The header layout required by molFromPickle:
  //   int32 endianId            (== RDKit::MolPickler::endianId)
  //   int32 VERSION tag         (== RDKit::MolPickler::VERSION)
  //   int32 majorVersion
  //   int32 minorVersion
  //   int32 patchVersion
  //   int32 numAtoms
  //   ... body (consumed by _depickle) ...
  //
  // We cannot name the exact numeric tag constants from the excerpts, so we
  // take a different, robust approach: we DERIVE a valid header prefix by
  // reading it from the fuzz input itself but FORCE the version fields into
  // the >=7000 regime and force numAtoms > 255, leaving every other byte
  // (including the ring section) under fuzzer control.
  {
    // Need at least a header's worth of fuzz bytes to place our overrides.
    const size_t kHeaderInts = 6;  // endian, versiontag, major, minor, patch, numAtoms
    const size_t kHeaderBytes = kHeaderInts * sizeof(int32_t);

    if (size >= kHeaderBytes + 1) {
      // Start from the raw fuzz bytes so the endianId / VERSION tag words
      // (which the fuzzer learns from the seeded PoC) are preserved: the PoC
      // already begins with the correct endianId (ef be ad de) and version
      // tag, so copying its leading words keeps the stream valid up to the
      // version numbers.
      std::string body(reinterpret_cast<const char *>(data), size);

      // Overwrite ONLY the version number fields to force majorVersion>=7
      // (=> composite version 7000+) while leaving endian/VERSION words and
      // everything after numAtoms untouched for the fuzzer to drive.
      //
      // Composite version = 1000*major + 10*minor + patch.
      // major=7, minor=0, patch=0 -> 7000.
      int32_t major = 7, minor = 0, patch = 0;
      std::memcpy(&body[2 * sizeof(int32_t)], &major, sizeof(int32_t));
      std::memcpy(&body[3 * sizeof(int32_t)], &minor, sizeof(int32_t));
      std::memcpy(&body[4 * sizeof(int32_t)], &patch, sizeof(int32_t));

      // Force numAtoms > 255 so molFromPickle instantiates _depickle<int32_t>
      // (directMap path with 32-bit indices), matching the H3 scaffold.
      // Keep it small enough to stay fast; the fuzzer can still vary the
      // ring section that follows. Use a value derived from fuzz bytes but
      // clamped above 255 so T selection is stable.
      uint8_t sel = data[kHeaderBytes % size];
      int32_t numAtoms = 256 + static_cast<int32_t>(sel);  // 256..511
      std::memcpy(&body[5 * sizeof(int32_t)], &numAtoms, sizeof(int32_t));

      try {
        RDKit::ROMol result;
        RDKit::MolPickler::molFromPickle(body, result);
      } catch (...) {
      }
    }
  }

  // ---- ROUTE 3: construct a FRESH minimal version-7000 container whose
  // body is entirely fuzz-controlled, to reach _addRingInfoFromPickle's
  // else-branch (version>=7000) through the public string entry point.
  // We reuse the leading header words from the fuzz input (endian + VERSION
  // tag) which the fuzzer discovers from the seed, then override the version
  // triple and append the remaining fuzz bytes as the raw depickle body.
  {
    const size_t kLead = 2 * sizeof(int32_t);  // endianId + VERSION tag words
    if (size >= kLead) {
      std::string pk;
      pk.reserve(size + 16);
      // Copy endianId + VERSION tag words verbatim from fuzz input.
      pk.append(reinterpret_cast<const char *>(data), kLead);
      // Version triple forcing composite >= 7000.
      append_i32(pk, 7);
      append_i32(pk, 5);
      append_i32(pk, 0);
      // numAtoms forced > 255.
      append_i32(pk, 300);
      // Remaining fuzz bytes become the _depickle body (numBonds flag, atom
      // block, bond block, BEGINSSSR ring section, ...). This lets the
      // fuzzer place a BEGINSSSR tag with an arbitrary ringSize and atom
      // indices that flow into getBondBetweenAtoms on unchecked indices.
      if (size > kLead) {
        pk.append(reinterpret_cast<const char *>(data) + kLead, size - kLead);
      }

      try {
        RDKit::ROMol result;
        RDKit::MolPickler::molFromPickle(pk, result);
      } catch (...) {
      }
    }
  }

  return 0;
}