// Copyright 2020 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

#include <fuzzer/FuzzedDataProvider.h>
#include <memory>
#include <sstream>
#include <string>
#include <GraphMol/MolPickler.h>

// Additional public-API headers (quoted/angled form matching the project).
#include <GraphMol/ROMol.h>
#include <GraphMol/RingInfo.h>

// H2 route: drive bytes through the pickle deserializer, but force the
// <= 255 atoms branch (the unsigned char template instantiation) so that
// _depickle<unsigned char> -> _addRingInfoFromPickle<unsigned char> ->
// RingInfo::addRing runs on a different code path than the recorded PoC
// (which took the int32_t template). We build the outer pickle container
// in the harness with the fixed magic/version/header bytes that make the
// library take the >255==false branch, and splice fuzz bytes into the
// fields that matter (numRings, ringSize, per-ring indices) so libFuzzer
// starts inside the right dialect.
//
// We deliberately do NOT call RingInfo::addRing directly with raw vectors
// (that misuses the API and crashes on any build). Instead we go through
// the real public molFromPickle entry point, letting the library's own
// deserialization construct and populate the vectors handed to addRing.

namespace {

// RDKit pickle constants (from MolPickler.h / MolPickler.cpp, stable public
// serialization format). We reproduce the small integer tag values needed to
// assemble a minimal valid header. These mirror the enum values the library
// writes; they are part of the on-disk format, not re-implemented logic.
constexpr int32_t kEndianId = 0xDEADBEEF;

// Append a little-endian 32-bit value.
void putInt32(std::string &s, int32_t v) {
  uint32_t u = static_cast<uint32_t>(v);
  s.push_back(static_cast<char>(u & 0xff));
  s.push_back(static_cast<char>((u >> 8) & 0xff));
  s.push_back(static_cast<char>((u >> 16) & 0xff));
  s.push_back(static_cast<char>((u >> 24) & 0xff));
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Route A (anchor): feed the raw bytes straight through the public
  // istream-less molFromPickle(string, ROMol&) entry point exactly as the
  // reference harness does. This preserves the recorded PoC's bytes-to-API
  // mapping so the seed remains valid, and exercises the int32_t template
  // path for inputs whose numAtoms field is > 255.
  {
    FuzzedDataProvider fdp(data, size);
    std::string raw = fdp.ConsumeRemainingBytesAsString();
    try {
      RDKit::ROMol result;
      RDKit::MolPickler::molFromPickle(raw, result);
    } catch (...) {
    }
  }

  // Route B (NEW route for H2): synthesize a pickle header that forces the
  // unsigned-char template instantiation (numAtoms <= 255) and lets the
  // fuzzer own the ring section fields. The library itself builds the INT_VECTs
  // handed to RingInfo::addRing, so any crash here is a genuine library defect
  // along the <7000-version, unsigned-char-template addRing path -- a path the
  // recorded PoC (int32_t template) did not exercise.
  if (size >= 4) {
    // Derive controlling fields from the fuzz bytes, giving libFuzzer the
    // full range for the ones that matter.
    uint8_t numAtoms = data[0];      // kept <= 255 by construction (uint8_t)
    // We must stay <= 255 to hit the unsigned-char template. numAtoms is a
    // single byte so it is always <= 255.

    std::string pk;
    // endian id
    putInt32(pk, kEndianId);
    // VERSION tag: MolPickler writes a "VERSION" tag as an int32. The value
    // is an internal enum; we use the canonical constant the library emits.
    // Tags::VERSION == 10 in the RDKit pickle format.
    putInt32(pk, 10 /* VERSION tag */);
    // major/minor/patch version -> compose a version < 7000 so the <7000
    // ring branch (direct bond indices, like the PoC path) is taken, but
    // with the unsigned-char template because numAtoms <= 255.
    // majorVersion computed as 1000*major + minor*10 + patch.
    // Choose major=1,minor=0,patch=0 -> 1000? That == 1000 (< 7000). But
    // major==1 with minor/patch 0 would give computed 1000 only if we avoid
    // the special "majorVersion == 1" V1 path (which requires the raw
    // composed value == 1, i.e. major=0,minor=0,patch=1). Use major=6.
    putInt32(pk, 6);  // majorVersion
    putInt32(pk, 0);  // minorVersion
    putInt32(pk, 0);  // patchVersion
    // => composed = 6000, < 7000 and != 1, selects normal _depickle path.

    // numAtoms (int32) <= 255 selects _depickle<unsigned char>.
    putInt32(pk, static_cast<int32_t>(numAtoms));

    // From here on, splice the remaining fuzz bytes verbatim as the body of
    // the pickle (atom section, bond section, ring section, etc.). The library
    // reads single-byte values for the unsigned-char template, so the fuzzer
    // can directly supply numRings/ringSize/index bytes. We let the library
    // parse whatever it finds; malformed bodies simply throw and are caught.
    pk.append(reinterpret_cast<const char *>(data) + 1, size - 1);

    try {
      RDKit::ROMol result;
      RDKit::MolPickler::molFromPickle(pk, result);

      // Metamorphic / sanity oracle on the resulting ring info. If the mol
      // deserialized and has ring info, the RingInfo invariants must hold:
      // numRings() must equal the number of atom-ring and bond-ring vectors.
      RDKit::RingInfo *ri = result.getRingInfo();
      if (ri && ri->isInitialized()) {
        unsigned int nr = ri->numRings();
        if (ri->atomRings().size() != nr || ri->bondRings().size() != nr) {
          fprintf(stderr,
                  "[oracle:ringinfo-count] numRings=%u atomRings=%zu "
                  "bondRings=%zu\n",
                  nr, ri->atomRings().size(), ri->bondRings().size());
          std::abort();
        }
        // Every atom-ring entry must reference an atom index within bounds of
        // the molecule the library claims to have deserialized. A valid
        // implementation never records a ring member index >= getNumAtoms().
        unsigned int na = result.getNumAtoms();
        for (const auto &ring : ri->atomRings()) {
          for (int idx : ring) {
            if (idx < 0 || static_cast<unsigned int>(idx) >= na) {
              fprintf(stderr,
                      "[oracle:ring-atom-oob] idx=%d numAtoms=%u\n", idx, na);
              std::abort();
            }
          }
        }
        unsigned int nb = result.getNumBonds();
        for (const auto &ring : ri->bondRings()) {
          for (int idx : ring) {
            if (idx < 0 || static_cast<unsigned int>(idx) >= nb) {
              fprintf(stderr,
                      "[oracle:ring-bond-oob] idx=%d numBonds=%u\n", idx, nb);
              std::abort();
            }
          }
        }
      }
    } catch (...) {
    }
  }

  return 0;
}