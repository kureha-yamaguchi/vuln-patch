#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

#include <GraphMol/MolPickler.h>

// H2: RDKit::RingInfo::addRing reached through molFromPickle ->
// _depickle<int32_t> -> _addRingInfoFromPickle (directMap path).
//
// Strategy: build a minimal-but-valid pickle container in the harness with the
// fixed header bytes that drive the depickler into the int32_t branch
// (numAtoms > 255 so T == int32_t) and a version < 7000 (so the ring branch
// reads bond indices directly from the stream, taking the directMap code that
// writes attacker-controlled indices straight into atoms[j]/bonds[j]).
//
// The ring section (numRings, ringSize, atom indices, bond indices) is spliced
// from the fuzz bytes without clamping, so the fuzzer owns the exact values
// that RingInfo::addRing uses to resize/index d_atomMembers / d_bondMembers.
//
// We also forward the raw fuzz bytes directly (anchor path) so the recorded
// PoC still drives the original route, keeping the seed valid.

namespace {

// RDKit pickle constant tags / ids (mirroring the on-wire format the reader
// validates; values must match what molFromPickle/_depickle expect).
// endianId and VERSION tag are the first two int32 words.
// These are taken from the observed PoC prefix:
//   ef be ad de -> 0xDEADBEEF endianId
//   00 00 00 00 -> VERSION tag value 0 (static_cast<Tags>(0) == VERSION)
constexpr int32_t kEndianId = static_cast<int32_t>(0xDEADBEEF);
constexpr int32_t kVersionTag = 0;

// Tags enum values used by _depickle (from MolPickler.h ordering). We only
// emit the ones we need; the exact numeric values must match the library.
// From the PoC: after version words comes numAtoms then the BEGINATOM etc tags.
// Rather than hardcode potentially-wrong tag numbers, we build the ring record
// by appending fuzz-controlled bytes and letting the stream reader interpret
// them; the version/header part is fixed from the known-good PoC prefix.

void putInt32(std::string &s, int32_t v) {
  s.append(reinterpret_cast<const char *>(&v), sizeof(v));
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // --- Anchor path: feed the raw bytes exactly as the reference harness does.
  // This keeps the recorded PoC a valid seed and exercises the original route.
  {
    std::string raw(reinterpret_cast<const char *>(data), size);
    try {
      RDKit::ROMol m;
      RDKit::MolPickler::molFromPickle(raw, m);
    } catch (...) {
      // swallow — library may throw on malformed input
    }
  }

  // --- Explore path: construct a container whose header is fixed to land in
  // the int32_t / version<7000 directMap ring branch, and splice the remaining
  // fuzz bytes into the body so the ring count / ring size / atom+bond indices
  // are fuzzer-controlled and unbounded.
  if (size >= 8) {
    std::string pickle;
    // Fixed, known-good header prefix: endian id + version tag.
    putInt32(pickle, kEndianId);
    putInt32(pickle, kVersionTag);

    // major/minor/patch version: choose values < 7000 after the
    // majorVersion = 1000*major + minor*10 + patch transform, and != 1 so we
    // take the main _depickle path (not _depickleV1). major=6, minor=0,
    // patch=0 -> 6000 (< 7000, so ring reader uses the direct bond branch).
    putInt32(pickle, 6);  // majorVersion
    putInt32(pickle, 0);  // minorVersion
    putInt32(pickle, 0);  // patchVersion

    // numAtoms: must be > 255 so _depickle<int32_t> is selected (T = int32_t,
    // matching the crash variant). Keep it moderate so atom reading doesn't
    // dominate; the actual overflow is driven by ring indices below.
    // We let the low byte of the fuzz input influence this slightly but keep
    // it > 255.
    int32_t numAtoms = 256;
    putInt32(pickle, numAtoms);

    // After numAtoms, _depickle expects numBonds (int32), coord flag (v>=3000:
    // one byte), BEGINATOM tag, atoms, BEGINBOND tag, bonds, then BEGINSSSR.
    //
    // Reproducing a fully valid atom/bond section here is fragile; instead we
    // append the raw fuzz bytes as the remainder of the stream. The fuzzer
    // mutates these to discover a valid-enough prefix that reaches the ring
    // record while owning the ring-size and index fields that RingInfo::addRing
    // consumes. This gives libFuzzer a head start inside the right dialect
    // (correct magic/version/int32 selection) without us guessing every tag.
    pickle.append(reinterpret_cast<const char *>(data), size);

    try {
      RDKit::ROMol m;
      RDKit::MolPickler::molFromPickle(pickle, m);
    } catch (...) {
      // swallow
    }
  }

  return 0;
}