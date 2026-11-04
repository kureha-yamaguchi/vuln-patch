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

// Root cause being probed:
//   MolPickler::_addRingInfoFromPickle reads a ring size `ringSize` and a set
//   of atom/bond indices straight out of the pickle stream, then hands those
//   raw integers to RingInfo::addRing(). addRing() iterates `atomIndices` and,
//   for each value `i`, does d_atomMembers[i].push_back(sz) after resize((i)+1)
//   -- but there is no validation that the indices are non-negative or that the
//   ring is otherwise consistent before the std::vector<int> push_back grows
//   its buffer. The __swap_out_circular_buffer / contiguous-container
//   annotation failure fires when the vector reallocates with corrupt state
//   driven by attacker-controlled index/size values from the pickle.
//
// This harness anchors on the exact bytes->API mapping of the reference target
// (a raw pickle string passed to MolPickler::molFromPickle) so the recorded PoC
// stays a valid seed, then EXPLORES sibling routes into the same region:
//   - the istream overload of molFromPickle (same depickle path),
//   - the ROMol(const std::string &pickle) constructor route-in,
//   - a round-trip re-pickle / re-depickle of any molecule that survives,
// each of which re-enters _depickle -> _addRingInfoFromPickle -> addRing.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Keep the reference harness's bytes->API mapping: the whole buffer IS the
  // pickle string, no length prefix, no re-encoding. This preserves the seed.
  std::string serializedMolString(reinterpret_cast<const char *>(data), size);

  // Route 1 (anchor): the string overload, exactly as the reference target.
  try {
    RDKit::ROMol result;
    RDKit::MolPickler::molFromPickle(serializedMolString, &result);

    // If depickling succeeded, drive the same parsed molecule through a
    // round-trip. Re-pickling then re-depickling re-enters the ring-info
    // depickle path (addRing) with indices derived from a real molecule,
    // a different way of reaching the same crash frame.
    try {
      std::string repickled;
      RDKit::MolPickler::pickleMol(result, repickled);

      RDKit::ROMol roundTrip;
      RDKit::MolPickler::molFromPickle(repickled, &roundTrip);
    } catch (...) {
    }
  } catch (...) {
  }

  // Route 2: the istream overload of molFromPickle. Same underlying _depickle
  // and _addRingInfoFromPickle, but reached through a different public entry
  // so a fix that only hardened one overload still gets exercised here.
  try {
    std::stringstream ss(serializedMolString);
    RDKit::ROMol result2;
    RDKit::MolPickler::molFromPickle(ss, &result2);
  } catch (...) {
  }

  // Route 3: the ROMol(const std::string &pickle) constructor route-in, which
  // internally calls molFromPickle -> _depickle -> _addRingInfoFromPickle.
  try {
    RDKit::ROMol result3(serializedMolString);
    (void)result3;
  } catch (...) {
  }

  return 0;
}