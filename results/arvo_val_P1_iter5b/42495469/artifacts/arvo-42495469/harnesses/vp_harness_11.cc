#include <fuzzer/FuzzedDataProvider.h>
#include <memory>
#include <sstream>
#include <string>
#include <GraphMol/MolPickler.h>

#include <GraphMol/RWMol.h>
#include <GraphMol/ROMol.h>
#include <GraphMol/Conformer.h>

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <map>

namespace {

// Build (once per atom count) a valid pickle of a simple carbon chain with
// no conformers. Returns empty string if the pickle does not end with a
// single-byte ENDMOL tag (layout we can splice into).
const std::string &basePickle(unsigned int nAtoms) {
  static std::map<unsigned int, std::string> cache;
  auto it = cache.find(nAtoms);
  if (it != cache.end()) return it->second;
  std::string out;
  try {
    RDKit::RWMol m;
    for (unsigned int i = 0; i < nAtoms; ++i) {
      m.addAtom(new RDKit::Atom(6), true, true);
    }
    for (unsigned int i = 1; i < nAtoms; ++i) {
      m.addBond(i - 1, i, RDKit::Bond::SINGLE);
    }
    RDKit::MolPickler::pickleMol(m, out);
    if (out.empty() ||
        static_cast<unsigned char>(out.back()) !=
            static_cast<unsigned char>(RDKit::MolPickler::ENDMOL)) {
      out.clear();
    }
  } catch (...) {
    out.clear();
  }
  return cache.emplace(nAtoms, out).first->second;
}

void checkConformers(const RDKit::ROMol &mol, const char *where) {
  unsigned int nAtoms = mol.getNumAtoms();
  double acc = 0.0;
  unsigned int seen = 0;
  for (auto cit = mol.beginConformers(); cit != mol.endConformers(); ++cit) {
    const RDKit::Conformer &conf = **cit;
    ++seen;
    if (conf.getNumAtoms() != nAtoms) {
      fprintf(stderr,
              "[oracle:conf-natoms] %s: conformer %u has %u atoms, mol has %u\n",
              where, conf.getId(), conf.getNumAtoms(), nAtoms);
      std::abort();
    }
    const RDGeom::POINT3D_VECT &pos = conf.getPositions();
    if (pos.size() != nAtoms) {
      fprintf(stderr,
              "[oracle:conf-positions] %s: positions %zu vs atoms %u\n", where,
              pos.size(), nAtoms);
      std::abort();
    }
    for (unsigned int i = 0; i < nAtoms; ++i) {
      const RDGeom::Point3D &p = conf.getAtomPos(i);
      acc += p.x + p.y + p.z;
    }
    // lookup by id must succeed for an id that is present
    const RDKit::Conformer &byId = mol.getConformer(conf.getId());
    (void)byId.is3D();
  }
  if (seen != mol.getNumConformers()) {
    fprintf(stderr, "[oracle:conf-count] %s: iterated %u vs reported %u\n",
            where, seen, mol.getNumConformers());
    std::abort();
  }
  volatile double sink = acc;
  (void)sink;
}

void roundTrip(const RDKit::ROMol &mol) {
  std::string again;
  try {
    RDKit::MolPickler::pickleMol(mol, again);
  } catch (...) {
    return;
  }
  RDKit::ROMol m2(again);  // a pickle we just wrote must read back
  if (m2.getNumAtoms() != mol.getNumAtoms() ||
      m2.getNumConformers() != mol.getNumConformers()) {
    fprintf(stderr,
            "[oracle:roundtrip] atoms %u->%u conformers %u->%u\n",
            mol.getNumAtoms(), m2.getNumAtoms(), mol.getNumConformers(),
            m2.getNumConformers());
    std::abort();
  }
  auto a = mol.beginConformers();
  auto b = m2.beginConformers();
  for (; a != mol.endConformers() && b != m2.endConformers(); ++a, ++b) {
    if ((*a)->getNumAtoms() != (*b)->getNumAtoms() ||
        (*a)->getId() != (*b)->getId()) {
      fprintf(stderr, "[oracle:roundtrip-conf] conformer mismatch\n");
      std::abort();
    }
  }
  checkConformers(m2, "roundtrip");
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  FuzzedDataProvider fdp(data, size);
  std::string serializedMolString = fdp.ConsumeRemainingBytesAsString();

  // ---- New route: crafted pickle with a fuzzer-owned conformer section ----
  if (size >= 5) {
    uint8_t ctrl = data[0];
    unsigned int nAtoms = (ctrl >> 2) & 0x0f;
    if (ctrl & 0x2) nAtoms += 256;  // int32 index encoding (T=int32_t)
    const std::string &base = basePickle(nAtoms);
    if (!base.empty()) {
      std::string crafted(base.data(), base.size() - 1);  // drop ENDMOL
      crafted.push_back(static_cast<char>(
          (ctrl & 0x1) ? RDKit::MolPickler::BEGINCONFS_DOUBLE
                       : RDKit::MolPickler::BEGINCONFS));
      // conformer count: full int32 range from the fuzz bytes
      crafted.append(reinterpret_cast<const char *>(data + 1), 4);
      // conformer records (id, flags, numAtoms, coordinates...) are raw
      crafted.append(reinterpret_cast<const char *>(data + 5), size - 5);
      crafted.push_back(static_cast<char>(RDKit::MolPickler::ENDMOL));
      try {
        RDKit::ROMol cmol(crafted);
        checkConformers(cmol, "crafted");
        roundTrip(cmol);
      } catch (...) {
      }
    }
  }

  // ---- Anchor: same bytes-to-API mapping as the reference harness ----
  try {
    RDKit::ROMol result;
    RDKit::MolPickler::molFromPickle(serializedMolString, result);
    checkConformers(result, "anchor");
  } catch (...) {
  }

  return 0;
}