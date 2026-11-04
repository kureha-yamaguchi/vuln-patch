#include <fuzzer/FuzzedDataProvider.h>
#include <memory>
#include <sstream>
#include <string>
#include <GraphMol/MolPickler.h>

#include <GraphMol/RWMol.h>

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <vector>

// H3 probe: ring indices that exceed numAtoms/numBonds in the small-molecule
// (unsigned char index) pickle dialect. Two routes into
// _depickle<unsigned char> / _addRingInfoFromPickle:
//   (a) a synthesized modern small-molecule pickle (n atoms forming a cycle)
//       whose SSSR section is replaced by the fuzz bytes;
//   (b) the raw fuzz bytes fed to ROMol(const std::string&), as the reference
//       harness feeds them to molFromPickle.
// After each successful depickle, the ring info is checked against the
// molecule it belongs to.

namespace {

struct Tmpl {
  std::string prefix;  // everything up to (not including) the BEGINSSSR tag
  std::string tail;    // the no-ring pickle after the bond block
  bool ok = false;
};

Tmpl buildTmpl(unsigned int n) {
  Tmpl t;
  try {
    RDKit::RWMol m;
    for (unsigned int i = 0; i < n; ++i) {
      RDKit::Atom a(6);
      m.addAtom(&a, true, false);
    }
    for (unsigned int i = 0; i < n; ++i) {
      m.addBond(i, (i + 1) % n, RDKit::Bond::SINGLE);
    }
    std::string noRing;
    RDKit::MolPickler::pickleMol(m, noRing);

    RDKit::INT_VECT atoms, bonds;
    for (unsigned int i = 0; i < n; ++i) {
      atoms.push_back(static_cast<int>(i));
      bonds.push_back(static_cast<int>(i));
    }
    RDKit::RingInfo *ri = m.getRingInfo();
    if (!ri->isInitialized()) {
      ri->initialize();
    }
    ri->addRing(atoms, bonds);
    std::string withRing;
    RDKit::MolPickler::pickleMol(m, withRing);

    size_t L = 0;
    while (L < withRing.size() && L < noRing.size() &&
           withRing[L] == noRing[L]) {
      ++L;
    }
    if (L < withRing.size() && L <= noRing.size() &&
        static_cast<unsigned char>(withRing[L]) ==
            static_cast<unsigned char>(RDKit::MolPickler::BEGINSSSR)) {
      t.prefix = withRing.substr(0, L + 1);  // include BEGINSSSR tag byte
      t.tail = noRing.substr(L);
      t.ok = true;
    }
  } catch (...) {
    t.ok = false;
  }
  return t;
}

void oracleFail(const char *id, const char *what) {
  fprintf(stderr, "[oracle:%s] %s\n", id, what);
  std::abort();
}

// Ring info accepted by the depickler must be consistent with the molecule.
void exerciseRings(const RDKit::ROMol &m) {
  const RDKit::RingInfo *ri = m.getRingInfo();
  if (!ri || !ri->isInitialized()) {
    return;
  }
  const unsigned int na = m.getNumAtoms();
  const unsigned int nb = m.getNumBonds();
  const auto &ar = ri->atomRings();
  const auto &br = ri->bondRings();
  if (ar.size() != br.size()) {
    oracleFail("ring-count", "atomRings().size() != bondRings().size()");
  }
  if (ri->numRings() != ar.size()) {
    oracleFail("ring-count", "numRings() != atomRings().size()");
  }
  size_t totalAtomEntries = 0;
  for (const auto &ring : ar) {
    for (int idx : ring) {
      if (idx < 0 || static_cast<unsigned int>(idx) >= na) {
        oracleFail("ring-atom-range",
                   "depickled ring atom index outside [0, numAtoms)");
      }
      ++totalAtomEntries;
    }
  }
  size_t totalBondEntries = 0;
  for (const auto &ring : br) {
    for (int idx : ring) {
      if (idx < 0 || static_cast<unsigned int>(idx) >= nb) {
        oracleFail("ring-bond-range",
                   "depickled ring bond index outside [0, numBonds)");
      }
      ++totalBondEntries;
    }
  }
  size_t sumAtom = 0;
  for (unsigned int i = 0; i < na; ++i) {
    sumAtom += ri->numAtomRings(i);
  }
  size_t sumBond = 0;
  for (unsigned int i = 0; i < nb; ++i) {
    sumBond += ri->numBondRings(i);
  }
  if (sumAtom != totalAtomEntries) {
    oracleFail("ring-membership",
               "sum(numAtomRings) != number of ring atom entries");
  }
  if (sumBond != totalBondEntries) {
    oracleFail("ring-membership",
               "sum(numBondRings) != number of ring bond entries");
  }
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size == 0) {
    return 0;
  }

  static Tmpl tmpls[6];
  static bool inited = false;
  if (!inited) {
    for (unsigned int k = 0; k < 6; ++k) {
      tmpls[k] = buildTmpl(3 + k);
    }
    inited = true;
  }

  FuzzedDataProvider fdp(data, size);
  std::string serializedMolString = fdp.ConsumeRemainingBytesAsString();

  // Route (a): small-molecule (unsigned char) pickle with fuzz-owned SSSR.
  {
    const Tmpl &t = tmpls[data[0] % 6];
    if (t.ok) {
      std::string spliced;
      spliced.reserve(t.prefix.size() + serializedMolString.size() +
                      t.tail.size());
      spliced.append(t.prefix);
      spliced.append(serializedMolString);
      spliced.append(t.tail);
      try {
        RDKit::ROMol m(spliced);
        exerciseRings(m);
      } catch (...) {
      }
    }
  }

  // Route (b): the raw bytes, same mapping as the reference harness, but
  // through the ROMol pickle constructor, then the ring-info consumers.
  try {
    RDKit::ROMol result(serializedMolString);
    exerciseRings(result);
  } catch (...) {
  }

  return 0;
}