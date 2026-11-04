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
#include <GraphMol/ROMol.h>
#include <GraphMol/RingInfo.h>

// Sibling-bug harness for the bad-parameters-to-__sanitizer_annotate_contiguous_container
// crash in RingInfo::addRing reached through MolPickler::_addRingInfoFromPickle.
//
// ROOT CAUSE: the depickler reads ring descriptors (ring count, ring size,
// per-ring atom/bond indices) straight from the untrusted pickle stream and
// feeds them into RingInfo::addRing / RingInfo::preallocate without validating
// them against the molecule's actual atom/bond counts.  addRing then does
//   d_atomMembers[i].push_back(sz)
// where `i` is an attacker-controlled index and the vectors are sized from the
// (also attacker-controlled) atom/bond counts.  A mismatch corrupts vector
// bookkeeping, which ASan catches as a bad contiguous-container annotation on
// the slow push_back path.
//
// ANCHOR: feed (data,size) to molFromPickle exactly as the reference harness
// does -- same construction, no re-encoding -- so the recorded PoC remains a
// valid seed and still drives _depickle -> _addRingInfoFromPickle -> addRing.
//
// EXPLORE: after the primary depickle, drive the same parsed state through
// additional public entry points (the ROMol(pickle) constructor and a
// re-pickle / re-depickle round trip), and interrogate the resulting RingInfo
// so that any corrupt ring bookkeeping gets exercised on more code paths.

static void exerciseRingInfo(const RDKit::ROMol &mol) {
  const RDKit::RingInfo *ri = mol.getRingInfo();
  if (!ri || !ri->isInitialized()) {
    return;
  }
  // Walk the ring tables; these read back exactly the structures addRing
  // populated from the untrusted stream.
  unsigned int nrings = ri->numRings();
  for (unsigned int r = 0; r < nrings; ++r) {
    const auto &atomRing = ri->atomRings()[r];
    const auto &bondRing = ri->bondRings()[r];
    volatile size_t acc = atomRing.size() + bondRing.size();
    (void)acc;
  }
  unsigned int na = mol.getNumAtoms();
  for (unsigned int a = 0; a < na; ++a) {
    volatile unsigned int c = ri->numAtomRings(a);
    (void)c;
  }
  unsigned int nb = mol.getNumBonds();
  for (unsigned int b = 0; b < nb; ++b) {
    volatile unsigned int c = ri->numBondRings(b);
    (void)c;
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  FuzzedDataProvider fdp(data, size);

  // Keep the reference harness's bytes-to-API mapping: the whole remaining
  // buffer is the pickle blob.  No length prefix, no re-encoding.
  std::string serializedMolString = fdp.ConsumeRemainingBytesAsString();

  // Path 1: the exact reference call -- this is what the PoC was shaped for.
  try {
    RDKit::ROMol result;
    RDKit::MolPickler::molFromPickle(serializedMolString, result);
    exerciseRingInfo(result);

    // Metamorphic / re-entrant exploration: round-trip the (successfully)
    // depickled molecule.  If depickling produced a self-consistent molecule,
    // re-pickling and re-depickling should also succeed and yield matching
    // ring counts.  A corrupt RingInfo built from untrusted indices tends to
    // blow up on one of these additional passes.
    try {
      std::string repickled;
      RDKit::MolPickler::pickleMol(result, repickled);

      RDKit::ROMol result2;
      RDKit::MolPickler::molFromPickle(repickled, result2);
      exerciseRingInfo(result2);
    } catch (...) {
      // Re-pickle/re-depickle may legitimately reject; ignore.
    }
  } catch (...) {
    // Primary depickle may legitimately reject malformed input.
  }

  // Path 2: sibling public entry point -- the ROMol(const std::string&)
  // constructor routes straight into molFromPickle through a different call
  // chain (RWMol/ROMol construction).  Drive the same bytes through it so the
  // under-fuzzed construction path is covered too.
  try {
    std::unique_ptr<RDKit::ROMol> m(new RDKit::ROMol(serializedMolString));
    exerciseRingInfo(*m);
  } catch (...) {
    // Constructor may throw on malformed pickle.
  }

  return 0;
}