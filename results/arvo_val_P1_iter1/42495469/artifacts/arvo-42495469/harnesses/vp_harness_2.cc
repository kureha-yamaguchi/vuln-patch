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
#include <GraphMol/RWMol.h>
#include <GraphMol/RingInfo.h>
#include <GraphMol/MolOps.h>
#include <GraphMol/Atom.h>
#include <GraphMol/Bond.h>

// Root-cause sibling probe for the _addRingInfoFromPickle / RingInfo::addRing
// crash:
//
//   #5 RingInfo::addRing(...)            push_back into a vector<int> that was
//                                        annotated with a stale size, so the
//                                        container-annotation check blows up.
//
// The underlying assumption the crash violates lives in
// _addRingInfoFromPickle: it trusts the pickled numRings / ringSize / atom
// indices and feeds them straight into RingInfo::addRing. addRing in turn
// indexes d_atomMembers[i] by the raw (possibly negative, possibly huge) atom
// index "i" taken from the ring, and preallocate() sizes the member vectors
// from getNumAtoms()/getNumBonds(). Any mismatch between the declared atom
// count, the ring indices, and the member-vector sizing is a sibling of the
// original bug.
//
// The reference harness drives bytes straight into
// MolPickler::molFromPickle(std::string, ROMol&). We keep that exact
// bytes->API mapping as the ANCHOR, but first EXPLORE by driving the parsed
// molecule through additional public query/transform calls and a RingInfo
// cross-check that no sanitizer performs.

namespace {

// Oracle: after a successful depickle, every ring reported by RingInfo must be
// internally consistent -- atomRings and bondRings must have equal count, each
// ring's atom indices must be in-range for the molecule, and the per-atom
// membership table must agree with the ring listing. A correct depickler can
// never produce a RingInfo that violates these; if it does, the parser trusted
// ring data it should have rejected (same root cause as the addRing crash).
void checkRingInfoConsistency(const RDKit::ROMol &mol) {
  const RDKit::RingInfo *ri = mol.getRingInfo();
  if (!ri || !ri->isInitialized()) {
    return;
  }

  const unsigned int nAtoms = mol.getNumAtoms();
  const unsigned int nBonds = mol.getNumBonds();

  const auto &atomRings = ri->atomRings();
  const auto &bondRings = ri->bondRings();

  if (atomRings.size() != bondRings.size()) {
    fprintf(stderr,
            "[oracle:ringcount] atomRings.size()=%zu != bondRings.size()=%zu\n",
            atomRings.size(), bondRings.size());
    std::abort();
  }

  for (size_t r = 0; r < atomRings.size(); ++r) {
    const auto &ring = atomRings[r];
    const auto &bring = bondRings[r];

    if (ring.size() != bring.size()) {
      fprintf(stderr,
              "[oracle:ringlen] ring %zu atom len=%zu != bond len=%zu\n", r,
              ring.size(), bring.size());
      std::abort();
    }

    for (int ai : ring) {
      if (ai < 0 || static_cast<unsigned int>(ai) >= nAtoms) {
        fprintf(stderr,
                "[oracle:atomidx] ring %zu references atom index %d, "
                "but mol has %u atoms\n",
                r, ai, nAtoms);
        std::abort();
      }
      // Membership table must list this ring for this atom.
      bool found = false;
      for (int ridx : ri->atomMembers(static_cast<unsigned int>(ai))) {
        if (ridx == static_cast<int>(r)) {
          found = true;
          break;
        }
      }
      if (!found) {
        fprintf(stderr,
                "[oracle:membership] atom %d in ring %zu not in its "
                "membership list\n",
                ai, r);
        std::abort();
      }
    }

    for (int bi : bring) {
      if (bi < 0 || static_cast<unsigned int>(bi) >= nBonds) {
        fprintf(stderr,
                "[oracle:bondidx] ring %zu references bond index %d, "
                "but mol has %u bonds\n",
                r, bi, nBonds);
        std::abort();
      }
    }
  }
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  FuzzedDataProvider fdp(data, size);

  // SAME bytes->API mapping as the reference harness: the whole input is the
  // pickle string. This keeps the recorded PoC a valid seed.
  std::string serializedMolString = fdp.ConsumeRemainingBytesAsString();

  // ---- EXPLORE #1: ROMol(const std::string&) constructor route-in. -------
  // This reaches molFromPickle through ROMol::ROMol(pickle), a public entry
  // point distinct from the static molFromPickle call the reference harness
  // uses. Same depickle path, different caller frame. If the pickle is
  // malformed it throws; swallow it.
  try {
    RDKit::ROMol m(serializedMolString);

    // Drive the parsed molecule through query/transform calls that touch the
    // ring and valence code before the anchor, so function coverage accrues
    // even on the vulnerable build (these run only when the pickle is valid,
    // i.e. not the crashing PoC).
    checkRingInfoConsistency(m);

    try {
      RDKit::MolOps::fastFindRings(m);
      checkRingInfoConsistency(m);
    } catch (...) {
    }

    // Exercise atom/bond iteration + valence queries.
    try {
      for (auto atom : m.atoms()) {
        (void)atom->getDegree();
        (void)atom->getIsotope();
      }
      for (auto bond : m.bonds()) {
        (void)bond->getBeginAtomIdx();
        (void)bond->getEndAtomIdx();
      }
    } catch (...) {
    }
  } catch (...) {
    // Not a valid pickle via the constructor route; fall through to the anchor.
  }

  // ---- ANCHOR: the exact call the recorded PoC was shaped for. -----------
  // molFromPickle(std::string, ROMol&) -> _depickle -> _addRingInfoFromPickle
  // -> RingInfo::addRing. This is where the original crash lands.
  try {
    RDKit::ROMol result;
    RDKit::MolPickler::molFromPickle(serializedMolString, result);

    // Post-anchor oracle: on a FIXED build the crash is gone and we reach
    // here. Verify the depickled RingInfo is internally consistent -- a check
    // no sanitizer does, catching a fix that merely suppressed the annotation
    // symptom while still accepting corrupt ring data.
    checkRingInfoConsistency(result);
  } catch (...) {
  }

  return 0;
}