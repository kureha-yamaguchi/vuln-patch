#include <fuzzer/FuzzedDataProvider.h>
#include <memory>
#include <sstream>
#include <string>
#include <GraphMol/MolPickler.h>

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

namespace {

void putLE32(std::string &s, uint32_t v) {
  s.push_back(static_cast<char>(v & 0xff));
  s.push_back(static_cast<char>((v >> 8) & 0xff));
  s.push_back(static_cast<char>((v >> 16) & 0xff));
  s.push_back(static_cast<char>((v >> 24) & 0xff));
}

// After a successful depickle, the molecule must be self-consistent:
// every ring atom/bond index must refer to an existing atom/bond, and
// every bond must reference existing atoms.
void checkConsistency(RDKit::ROMol &mol, const char *route) {
  const unsigned int nAtoms = mol.getNumAtoms();
  const unsigned int nBonds = mol.getNumBonds();

  for (unsigned int i = 0; i < nBonds; ++i) {
    RDKit::Bond *b = mol.getBondWithIdx(i);
    if (!b) {
      fprintf(stderr, "[oracle:%s-null-bond] bond %u is null\n", route, i);
      std::abort();
    }
    unsigned int bi = b->getBeginAtomIdx();
    unsigned int ei = b->getEndAtomIdx();
    if (bi >= nAtoms || ei >= nAtoms) {
      fprintf(stderr,
              "[oracle:%s-bond-atom-range] bond %u atoms (%u,%u) nAtoms=%u\n",
              route, i, bi, ei, nAtoms);
      std::abort();
    }
  }

  RDKit::RingInfo *ri = mol.getRingInfo();
  if (!ri || !ri->isInitialized()) return;

  const auto &aRings = ri->atomRings();
  const auto &bRings = ri->bondRings();
  if (aRings.size() != bRings.size()) {
    fprintf(stderr, "[oracle:%s-ring-count] atomRings=%zu bondRings=%zu\n",
            route, aRings.size(), bRings.size());
    std::abort();
  }
  for (size_t r = 0; r < aRings.size(); ++r) {
    for (int idx : aRings[r]) {
      if (idx < 0 || static_cast<unsigned int>(idx) >= nAtoms) {
        fprintf(stderr,
                "[oracle:%s-ring-atom-range] ring %zu atom idx %d nAtoms=%u\n",
                route, r, idx, nAtoms);
        std::abort();
      }
    }
    for (int idx : bRings[r]) {
      if (idx < 0 || static_cast<unsigned int>(idx) >= nBonds) {
        fprintf(stderr,
                "[oracle:%s-ring-bond-range] ring %zu bond idx %d nBonds=%u\n",
                route, r, idx, nBonds);
        std::abort();
      }
    }
    // Walk the ring through the graph using only validated indices.
    const auto &ring = aRings[r];
    for (size_t j = 0; j < ring.size(); ++j) {
      unsigned int a1 = static_cast<unsigned int>(ring[j]);
      unsigned int a2 = static_cast<unsigned int>(ring[(j + 1) % ring.size()]);
      (void)mol.getAtomWithIdx(a1)->getAtomicNum();
      (void)mol.getBondBetweenAtoms(a1, a2);
    }
  }
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  FuzzedDataProvider fdp(data, size);
  std::string serializedMolString = fdp.ConsumeRemainingBytesAsString();

  // ---- Route H9: legacy version-1 pickle -> MolPickler::_depickleV1 ----
  // Scaffold: endian id, VERSION tag (0), major=0, minor=0, patch=1.
  // The fuzzer owns the whole body after the header.
  {
    std::string v1;
    v1.reserve(20 + serializedMolString.size());
    putLE32(v1, 0xDEADBEEFu);  // endianId
    putLE32(v1, 0u);           // VERSION tag
    putLE32(v1, 0u);           // major
    putLE32(v1, 0u);           // minor
    putLE32(v1, 1u);           // patch -> combined version == 1
    v1.append(serializedMolString);

    bool ok = false;
    RDKit::ROMol v1mol;
    try {
      RDKit::MolPickler::molFromPickle(v1, v1mol);
      ok = true;
    } catch (...) {
    }
    if (ok) {
      checkConsistency(v1mol, "v1");
    }
  }

  // ---- Anchor: same byte mapping as the reference harness ----
  {
    bool ok = false;
    RDKit::ROMol result;
    try {
      RDKit::MolPickler::molFromPickle(serializedMolString, result);
      ok = true;
    } catch (...) {
    }
    if (ok) {
      checkConsistency(result, "main");
    }
  }

  return 0;
}