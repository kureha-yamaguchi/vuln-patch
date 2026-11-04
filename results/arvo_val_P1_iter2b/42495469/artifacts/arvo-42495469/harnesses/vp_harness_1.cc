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

// Root-cause probe for the __sanitizer_annotate_contiguous_container crash in
// RingInfo::addRing, reached through MolPickler::_addRingInfoFromPickle during
// pickle deserialization.
//
// The root cause: _addRingInfoFromPickle reads an attacker-controlled ring
// count and ring sizes from the pickle stream and feeds the ring atom/bond
// indices straight into RingInfo::addRing. addRing then does
// d_atomMembers[i].push_back(sz) / d_bondMembers[i].push_back(sz) for each
// index i, resizing the member vectors on demand based on those indices with no
// relation to the molecule's actual atom/bond counts. The crash sits in the
// std::vector growth path of those member vectors (push_back_slow_path ->
// swap_out_circular_buffer -> container annotation), so any pickle that drives
// addRing with inconsistent / adversarial ring descriptions exercises the same
// region.
//
// This harness anchors on the exact bytes-to-API mapping of the reference
// target (a raw pickle string handed to molFromPickle), so the recorded PoC
// remains a valid seed. It then EXPLORES the same parsed state through sibling
// entry points into molFromPickle: the ROMol(pickle-string) constructor and a
// second re-entrant depickle onto a reused molecule object. These are different
// public routes into the same _depickle/_addRingInfoFromPickle/addRing path
// that the generic reference harness never takes.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  FuzzedDataProvider fdp(data, size);

  // Keep the reference harness's mapping: the pickle payload is just the raw
  // remaining bytes, no length prefix, no re-encoding. This preserves the PoC.
  const std::string serializedMolString = fdp.ConsumeRemainingBytesAsString();

  // Route 1 (anchor): the exact call the original bug was found with.
  try {
    RDKit::ROMol result;
    RDKit::MolPickler::molFromPickle(serializedMolString, result);
  } catch (...) {
  }

  // Route 2 (sibling entry point): the public ROMol pickle-string constructor,
  // which funnels into MolPickler::molFromPickle via a different caller frame
  // (ROMol::ROMol). Same parsed pickle, different route into _depickle ->
  // _addRingInfoFromPickle -> RingInfo::addRing.
  try {
    RDKit::ROMol fromCtor(serializedMolString);
    (void)fromCtor;
  } catch (...) {
  }

  // Route 3 (re-entrant / reused molecule): depickle twice onto the same
  // molecule object. The second molFromPickle clears bookmarks but the ROMol
  // already carries RingInfo state / atoms from the first pass, so the
  // directMap decision and getNumAtoms()/getNumBonds() preallocation seen by
  // _addRingInfoFromPickle differ from a fresh molecule. This drives addRing
  // with a different starting member-vector configuration than Route 1.
  try {
    RDKit::ROMol reused;
    try {
      RDKit::MolPickler::molFromPickle(serializedMolString, reused);
    } catch (...) {
    }
    RDKit::MolPickler::molFromPickle(serializedMolString, reused);
  } catch (...) {
  }

  return 0;
}