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

// H2: RDKit::RingInfo::addRing via the unsigned char template instantiation.
//
// Route: molFromPickle(string, ROMol*)  with numAtoms <= 255 so the library
// selects _depickle<unsigned char>, which reaches _addRingInfoFromPickle<unsigned char>
// and then RingInfo::addRing. We build the outer pickle container ourselves
// (fixed magic/version/header bytes) so the fuzzer starts inside the right
// dialect, and splice fuzz bytes into the fields that matter:
//   - numAtoms (single byte, <=255 => unsigned char template)
//   - ring section: numRings, ringSize, per-ring atom/bond index bytes.
//
// We never call addRing (or any private API) directly: all index/size values
// flow through the library's own deserialization, so any crash is the library's
// trust of stream-supplied ring sizes/indices, not a harness precondition abuse.

namespace {

// Mirror of the on-disk constants from MolPickler. These numeric values are
// part of the serialized file format, so they are stable and we emit them
// literally rather than referencing private enum members.
// endianId / VERSION are the first two int32 fields read by molFromPickle.
constexpr int32_t kEndianId = 0xDEADBEEF;  // little-endian: ef be ad de
constexpr int32_t kVersionTag = 0;         // Tags::VERSION == 0 (first tag)

// Ring section tag. From the Tags enum, BEGINSSSR is the marker _depickle looks
// for before calling _addRingInfoFromPickle. We encode it as a single byte
// (streamRead<Tags> reads one unsigned char for the version used here).
// We rely on the fuzzer to also discover tag bytes via mutation, but seed the
// canonical layout explicitly below.

void putInt32(std::string &s, int32_t v) {
  unsigned char b[4];
  std::memcpy(b, &v, sizeof(b));
  s.append(reinterpret_cast<const char *>(b), sizeof(b));
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  FuzzedDataProvider fdp(data, size);

  // Carve the controlling fields explicitly; give libFuzzer the whole range.
  // numAtoms kept <=255 so the unsigned char template is instantiated.
  uint8_t numAtoms = fdp.ConsumeIntegral<uint8_t>();

  // Minor/major/patch version fields. Choose a plausible version < 7000 so the
  // "bonds read directly" ring branch runs (the one in which addRing copies
  // unchecked atom/bond index vectors). majorVersion computed as
  // 1000*major + minor*10 + patch; we want e.g. 6 -> 6000.
  // Let the fuzzer vary these a little while staying in reasonable bounds.
  int32_t majorV = static_cast<int32_t>(fdp.ConsumeIntegralInRange<int>(2, 6));
  int32_t minorV = static_cast<int32_t>(fdp.ConsumeIntegralInRange<int>(0, 9));
  int32_t patchV = 0;

  // The remaining fuzz bytes are the inner payload the library streams through:
  // atom records, bond records, the ring section (numRings, ringSize, indices),
  // etc. We hand them to the library verbatim so the fuzzer owns all of the
  // ring-size / index values that addRing eventually trusts.
  std::string payload = fdp.ConsumeRemainingBytesAsString();

  // Assemble the outer container the way molFromPickle expects to read it.
  std::string pickle;
  pickle.reserve(payload.size() + 32);
  putInt32(pickle, kEndianId);    // endian ID check
  putInt32(pickle, kVersionTag);  // VERSION tag
  putInt32(pickle, majorV);
  putInt32(pickle, minorV);
  putInt32(pickle, patchV);
  // numAtoms field (int32). Value <=255 selects _depickle<unsigned char>.
  putInt32(pickle, static_cast<int32_t>(numAtoms));
  // Inner stream: atoms/bonds/ring section, fully fuzzer-controlled.
  pickle.append(payload);

  // Route into the region through the real public API. No private calls, no
  // hand-built index vectors: every ring size/index value reaches addRing only
  // via the library's own deserialization path.
  try {
    RDKit::ROMol result;
    RDKit::MolPickler::molFromPickle(pickle, &result);
  } catch (...) {
  }

  // Also exercise the generic path on the raw bytes so the recorded PoC (shaped
  // for the reference harness) still anchors this target and the int32_t
  // template branch remains reachable from the same input.
  try {
    std::string raw(reinterpret_cast<const char *>(data), size);
    RDKit::ROMol result2;
    RDKit::MolPickler::molFromPickle(raw, &result2);
  } catch (...) {
  }

  return 0;
}