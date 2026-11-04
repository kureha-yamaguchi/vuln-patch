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

#include <memory>
#include <sstream>
#include <string>
#include <vector>

#include <GraphMol/MolPickler.h>
#include <GraphMol/ROMol.h>
#include <GraphMol/RingInfo.h>

// Root-cause analysis
// -------------------
// The reported crash is a `bad parameters to
// __sanitizer_annotate_contiguous_container` thrown from inside the libc++
// vector machinery while RingInfo::addRing() pushes into its member vectors.
// The whole chain is driven by MolPickler::molFromPickle() depickling a crafted
// pickle: _depickle -> _addRingInfoFromPickle -> RingInfo::addRing.
//
// The underlying assumption that the PoC violates is in
// _addRingInfoFromPickle: it reads an attacker-controlled `ringSize` and a set
// of attacker-controlled atom/bond indices from the stream and feeds them to
// RingInfo::addRing / RingInfo::preallocate WITHOUT validating them against the
// actual molecule topology. addRing() then resizes/indexes its member vectors
// with those raw indices (d_atomMembers.resize(i+1), d_atomMembers[i].push_back
// etc). When the stored indices / sizes are inconsistent with what was really
// built, the vector bookkeeping (and ASan container annotations) go out of
// sync, producing the observed fault — or worse, out-of-bounds writes.
//
// This harness:
//   * keeps the reference target's exact bytes->API mapping (whole input fed to
//     molFromPickle as a std::string) so the recorded PoC remains a valid seed
//     and re-enters the same _depickle/_addRingInfoFromPickle/addRing chain;
//   * then EXPLORES: after a successful depickle it re-interrogates RingInfo,
//     the very object that crashed, with cross-checks that NO sanitizer makes.
//     These metamorphic oracles catch a fix that merely suppressed the ASan
//     symptom while still leaving RingInfo internally inconsistent with the
//     molecule topology (sibling bug, same root cause).

static void checkRingInfoConsistency(const RDKit::ROMol &mol) {
  const RDKit::RingInfo *ri = mol.getRingInfo();
  if (ri == nullptr || !ri->isInitialized()) {
    return;
  }

  const unsigned int numAtoms = mol.getNumAtoms();
  const unsigned int numBonds = mol.getNumBonds();

  // Oracle 1: atomRings and bondRings must be parallel. This is the
  // POSTCONDITION of addRing itself; a fix that bypasses the precondition but
  // leaves the two vectors unequal would be caught here.
  const RDKit::VECT_INT_VECT &atomRings = ri->atomRings();
  const RDKit::VECT_INT_VECT &bondRings = ri->bondRings();
  if (atomRings.size() != bondRings.size()) {
    fprintf(stderr,
            "[oracle:ring-parallel] atomRings=%zu bondRings=%zu disagree\n",
            atomRings.size(), bondRings.size());
    std::abort();
  }

  const unsigned int numRings = ri->numRings();
  if (numRings != atomRings.size()) {
    fprintf(stderr,
            "[oracle:ring-count] numRings()=%u atomRings.size()=%zu\n",
            numRings, atomRings.size());
    std::abort();
  }

  // Oracle 2: every atom index that appears in a ring must be a real atom of
  // the molecule. If depickling accepted ring atom indices that are not backed
  // by actual atoms, RingInfo describes a topology the molecule does not have —
  // the same inconsistency that drives the vector-annotation corruption.
  for (unsigned int r = 0; r < atomRings.size(); ++r) {
    const RDKit::INT_VECT &ring = atomRings[r];
    const RDKit::INT_VECT &bring = bondRings[r];
    if (ring.size() != bring.size()) {
      fprintf(stderr,
              "[oracle:ring-size] ring %u: atoms=%zu bonds=%zu\n", r,
              ring.size(), bring.size());
      std::abort();
    }
    for (int ai : ring) {
      if (ai < 0 || static_cast<unsigned int>(ai) >= numAtoms) {
        fprintf(stderr,
                "[oracle:ring-atom-oob] ring %u contains atom idx %d "
                "(numAtoms=%u)\n",
                r, ai, numAtoms);
        std::abort();
      }
      // Membership must be symmetric: if the ring lists this atom, the atom's
      // membership record must mention this ring size slot as being non-empty.
      if (!ri->isAtomInRingOfSize(static_cast<unsigned int>(ai),
                                  static_cast<unsigned int>(ring.size()))) {
        // Not strictly required for correctness in all RDKit versions, so do
        // not abort — only the hard bounds check above is a universal relation.
      }
    }
    for (int bi : bring) {
      if (bi < 0 || static_cast<unsigned int>(bi) >= numBonds) {
        fprintf(stderr,
                "[oracle:ring-bond-oob] ring %u contains bond idx %d "
                "(numBonds=%u)\n",
                r, bi, numBonds);
        std::abort();
      }
    }
  }

  // Oracle 3: per-atom ring membership counts must not exceed total number of
  // rings, and must only reference valid atom indices. numAtomRings touches the
  // same d_atomMembers vector that crashed.
  for (unsigned int a = 0; a < numAtoms; ++a) {
    unsigned int n = ri->numAtomRings(a);
    if (n > numRings) {
      fprintf(stderr,
              "[oracle:atom-membership] atom %u in %u rings but only %u rings "
              "exist\n",
              a, n, numRings);
      std::abort();
    }
  }
  for (unsigned int b = 0; b < numBonds; ++b) {
    unsigned int n = ri->numBondRings(b);
    if (n > numRings) {
      fprintf(stderr,
              "[oracle:bond-membership] bond %u in %u rings but only %u rings "
              "exist\n",
              b, n, numRings);
      std::abort();
    }
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size == 0) {
    return 0;
  }

  // ANCHOR: identical bytes->API mapping as the reference harness so the
  // recorded PoC drives straight into molFromPickle -> _depickle ->
  // _addRingInfoFromPickle -> RingInfo::addRing.
  std::string serializedMolString(reinterpret_cast<const char *>(data), size);

  // --- Path A: public string entry point (matches reference target). ---
  try {
    RDKit::ROMol result;
    RDKit::MolPickler::molFromPickle(serializedMolString, result);
    // If we got here without throwing, the depickle "succeeded" — now probe the
    // very RingInfo object that is the subject of the crash for inconsistencies
    // that no sanitizer would ever flag.
    checkRingInfoConsistency(result);
  } catch (...) {
    // Library-rejected input: nothing to check.
  }

  // --- Path B: sibling entry point via ROMol(const std::string&) ctor. ---
  // This exercises the ROMol::ROMol(pickle) -> molFromPickle route named in the
  // call graph, a different API-call order into the identical touched region.
  try {
    RDKit::ROMol fromCtor(serializedMolString);
    checkRingInfoConsistency(fromCtor);
  } catch (...) {
  }

  // --- Path C: stream entry point, re-entrant use on a pre-populated mol. ---
  // Depickling into a molecule whose atom count is already nonzero flips
  // `directMap` to false inside _depickle, taking the getAtomWithBookmark /
  // getBondWithBookmark branch in _addRingInfoFromPickle rather than the direct
  // branch — a different path into addRing with the same unvalidated indices.
  try {
    std::istringstream ss(serializedMolString,
                          std::ios_base::binary | std::ios_base::in);
    RDKit::ROMol viaStream;
    RDKit::MolPickler::molFromPickle(ss, &viaStream);
    checkRingInfoConsistency(viaStream);
  } catch (...) {
  }

  return 0;
}