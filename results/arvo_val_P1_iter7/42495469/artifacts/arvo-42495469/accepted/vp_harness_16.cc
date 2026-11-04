#include <fuzzer/FuzzedDataProvider.h>
#include <memory>
#include <sstream>
#include <string>
#include <GraphMol/MolPickler.h>
#include <GraphMol/RWMol.h>
#include <GraphMol/Conformer.h>

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <iterator>
#include <vector>

using namespace RDKit;

static void putI32(std::string &s, int32_t v) {
  char b[4];
  std::memcpy(b, &v, 4);
  s.append(b, 4);
}

// Oracle: every conformer that made it into a molecule must have exactly
// one position per atom, and the conformer count must match iteration.
static void checkMol(const ROMol &m, const char *where) {
  unsigned int na = m.getNumAtoms();
  unsigned int seen = 0;
  for (auto it = m.beginConformers(); it != m.endConformers(); ++it) {
    ++seen;
    if ((*it)->getNumAtoms() != na) {
      fprintf(stderr,
              "[oracle:conf-atoms] %s: conformer has %u positions, mol has %u "
              "atoms\n",
              where, (*it)->getNumAtoms(), na);
      std::abort();
    }
  }
  if (seen != m.getNumConformers()) {
    fprintf(stderr, "[oracle:conf-count] %s: iterated %u, reported %u\n", where,
            seen, m.getNumConformers());
    std::abort();
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Anchor string: identical mapping to the reference harness.
  std::string serializedMolString(reinterpret_cast<const char *>(data), size);

  FuzzedDataProvider fdp(data, size);

  // ---------------------------------------------------------------
  // Build a small, valid base molecule and derive a valid pickle prefix.
  // ---------------------------------------------------------------
  int nAtoms = fdp.ConsumeIntegralInRange<int>(1, 6);
  RWMol base;
  for (int i = 0; i < nAtoms; ++i) {
    int z = fdp.ConsumeIntegralInRange<int>(1, 17);
    base.addAtom(new Atom(z), true, true);
  }
  for (int i = 1; i < nAtoms; ++i) {
    base.addBond(static_cast<unsigned int>(i - 1), static_cast<unsigned int>(i),
                 Bond::SINGLE);
  }

  std::string p0, p1;
  try {
    MolPickler::pickleMol(base, p0);
    RWMol withConf(base);
    Conformer *c = new Conformer(nAtoms);
    for (int i = 0; i < nAtoms; ++i) {
      c->setAtomPos(i, RDGeom::Point3D(1.0 * i, 0.5 * i, -0.25 * i));
    }
    withConf.addConformer(c, true);
    MolPickler::pickleMol(withConf, p1);
  } catch (...) {
    p0.clear();
    p1.clear();
  }

  unsigned char endTag = static_cast<unsigned char>(MolPickler::ENDMOL);
  unsigned char confTag = static_cast<unsigned char>(MolPickler::BEGINCONFS);
  std::string confBlob;
  std::string prefix;
  if (!p0.empty() && static_cast<unsigned char>(p0.back()) == endTag) {
    prefix = p0.substr(0, p0.size() - 1);
    if (p1.size() > p0.size() + 4 &&
        p1.compare(0, prefix.size(), prefix) == 0 &&
        static_cast<unsigned char>(p1.back()) == endTag) {
      unsigned char t = static_cast<unsigned char>(p1[prefix.size()]);
      if (t == static_cast<unsigned char>(MolPickler::BEGINCONFS) ||
          t == static_cast<unsigned char>(MolPickler::BEGINCONFS_DOUBLE)) {
        confTag = t;
        size_t start = prefix.size() + 1 + 4;
        size_t end = p1.size() - 1;
        if (end > start) confBlob = p1.substr(start, end - start);
      }
    }
  }

  // ---------------------------------------------------------------
  // Splice fuzzer-owned count + elements into the CONFS / SGROUP section.
  // ---------------------------------------------------------------
  if (!prefix.empty()) {
    int mode = fdp.ConsumeIntegralInRange<int>(0, 3);
    int32_t count = fdp.ConsumeIntegral<int32_t>();  // full range, unclamped
    int reps = fdp.ConsumeIntegralInRange<int>(0, 4);
    size_t plen = fdp.ConsumeIntegralInRange<size_t>(0, 512);
    std::string payload = fdp.ConsumeBytesAsString(plen);
    bool terminate = fdp.ConsumeBool();

    std::string blob = prefix;
    unsigned char tag;
    switch (mode) {
      case 0:
        tag = confTag;
        break;
      case 1:
        tag = static_cast<unsigned char>(MolPickler::BEGINCONFS);
        break;
      case 2:
        tag = static_cast<unsigned char>(MolPickler::BEGINCONFS_DOUBLE);
        break;
      default:
        tag = static_cast<unsigned char>(MolPickler::BEGINSGROUP);
        break;
    }
    blob.push_back(static_cast<char>(tag));
    putI32(blob, count);
    if (tag == confTag && mode != 3) {
      for (int r = 0; r < reps; ++r) blob += confBlob;
    }
    blob += payload;
    if (terminate) blob.push_back(static_cast<char>(endTag));

    // directMap == true: depickle into empty molecule.
    try {
      ROMol r;
      MolPickler::molFromPickle(blob, r);
      checkMol(r, "spliced-empty");
    } catch (...) {
    }

    // directMap == false: depickle into a molecule that already has atoms.
    try {
      ROMol pre(base);
      MolPickler::molFromPickle(blob, pre);
      checkMol(pre, "spliced-nonempty");
    } catch (...) {
    }
  }

  // ---------------------------------------------------------------
  // Anchor: the raw bytes, exactly as the reference harness passes them.
  // ---------------------------------------------------------------
  try {
    ROMol result;
    MolPickler::molFromPickle(serializedMolString, result);
    checkMol(result, "raw");
  } catch (...) {
  }

  return 0;
}