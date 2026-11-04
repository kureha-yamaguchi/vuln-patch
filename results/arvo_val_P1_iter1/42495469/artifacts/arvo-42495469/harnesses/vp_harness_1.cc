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
#include <GraphMol/ROMol.h>
#include <GraphMol/RingInfo.h>

// Sibling-bug harness for the RingInfo::addRing / _addRingInfoFromPickle
// root cause reached via MolPickler::molFromPickle.
//
// ROOT CAUSE: _addRingInfoFromPickle reads a `ringSize` and ring member
// indices straight out of the pickle stream and feeds them to
// RingInfo::addRing without validating that the atom/bond indices are
// consistent with the molecule or with each other. addRing then does
//   d_atomMembers[i].push_back(sz);   // i taken verbatim from stream
// and
//   d_atomRings.push_back(atomIndices);
// The vector growth / ASan container-annotation path (__swap_out_circular_buffer,
// __annotate_contiguous_container) is where the bad-parameter abort surfaces,
// but the real issue is unvalidated attacker-controlled sizes/indices flowing
// from the pickle into vector operations.
//
// The reference harness drives molFromPickle generically with the raw bytes.
// We keep that exact bytes->API mapping (so the recorded PoC remains a valid
// seed) and then EXPLORE: we feed the same depickled state through additional
// public entry points and additional call paths that also reach the pickle
// parser, varying how the molecule is constructed so the fuzzer can discover
// sibling ways of violating addRing's assumptions.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  FuzzedDataProvider fdp(data, size);

  // Anchor: identical construction to the reference harness so the recorded
  // PoC maps byte-for-byte onto the pickle parser.
  std::string serializedMolString = fdp.ConsumeRemainingBytesAsString();

  // Path 1: the original public entry point -- molFromPickle(string, mol).
  // This is the exact path named in the crash stack
  // (molFromPickle -> _depickle -> _addRingInfoFromPickle -> addRing).
  {
    try {
      RDKit::ROMol result;
      RDKit::MolPickler::molFromPickle(serializedMolString, result);

      // Having depickled, exercise the RingInfo that _addRingInfoFromPickle
      // populated. If attacker-controlled ring indices slipped through, these
      // accessors walk the same d_atomRings / d_atomMembers vectors.
      if (result.getRingInfo() && result.getRingInfo()->isInitialized()) {
        const RDKit::RingInfo *ri = result.getRingInfo();
        unsigned int nrings = ri->numRings();
        for (unsigned int r = 0; r < nrings; ++r) {
          const auto &aring = ri->atomRings()[r];
          const auto &bring = ri->bondRings()[r];
          volatile size_t s = aring.size() + bring.size();
          (void)s;
        }
        // Probe per-atom / per-bond membership tables.
        unsigned int na = result.getNumAtoms();
        for (unsigned int a = 0; a < na; ++a) {
          volatile unsigned int c = ri->numAtomRings(a);
          (void)c;
        }
        unsigned int nb = result.getNumBonds();
        for (unsigned int b = 0; b < nb; ++b) {
          volatile unsigned int c = ri->numBondRings(b);
          (void)c;
        }
      }
    } catch (...) {
    }
  }

  // Path 2: the istream overload of molFromPickle. Same parser, different
  // public entry point -- MolPickler::molFromPickle(std::istream&, ROMol*).
  // The stream variant can take a different exception-handling / EOF path
  // through _addRingInfoFromPickle for identical bytes.
  {
    try {
      std::stringstream ss(serializedMolString);
      RDKit::ROMol result;
      RDKit::MolPickler::molFromPickle(ss, &result);
    } catch (...) {
    }
  }

  // Path 3: the ROMol(const std::string&) constructor route-in, which calls
  // molFromPickle internally (route-in: ROMol::ROMol -> molFromPickle).
  // This drives the same pickle through a different construction path where
  // the molecule starts empty (directMap semantics differ).
  {
    try {
      RDKit::ROMol fromCtor(serializedMolString);
      // Re-pickle and round-trip: if addRing stored inconsistent ring data,
      // re-serialising then re-parsing re-enters the vulnerable code with
      // library-produced (but still unvalidated-on-read) ring records.
      std::string repickled;
      RDKit::MolPickler::pickleMol(fromCtor, repickled);
      try {
        RDKit::ROMol roundTrip;
        RDKit::MolPickler::molFromPickle(repickled, roundTrip);

        // Metamorphic: a successful depickle/pickle round trip must preserve
        // the ring count. A mismatch means addRing's ring bookkeeping diverged
        // from what was serialised -- a genuine logic violation.
        if (fromCtor.getRingInfo() && roundTrip.getRingInfo() &&
            fromCtor.getRingInfo()->isInitialized() &&
            roundTrip.getRingInfo()->isInitialized()) {
          if (fromCtor.getRingInfo()->numRings() !=
              roundTrip.getRingInfo()->numRings()) {
            __builtin_trap();
          }
        }
      } catch (...) {
      }
    } catch (...) {
    }
  }

  return 0;
}