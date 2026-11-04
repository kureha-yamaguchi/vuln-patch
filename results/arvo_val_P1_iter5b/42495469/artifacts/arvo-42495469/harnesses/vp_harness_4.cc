#include <fuzzer/FuzzedDataProvider.h>
#include <memory>
#include <sstream>
#include <string>
#include <GraphMol/MolPickler.h>

#include <GraphMol/RWMol.h>

#include <cstdint>
#include <cstddef>
#include <cstring>

namespace {

// Build a non-empty molecule so that _depickle runs with directMap == false.
// That routes ring/bond/atom indices through getAtomWithBookmark /
// getBondWithBookmark instead of using them directly.
void buildBaseMol(RDKit::RWMol &mol, unsigned int nAtoms, bool closeRing) {
  for (unsigned int i = 0; i < nAtoms; ++i) {
    RDKit::Atom a((i % 3 == 2) ? 8 : 6);
    mol.addAtom(&a, true, false);
  }
  for (unsigned int i = 1; i < nAtoms; ++i) {
    mol.addBond(i - 1, i, RDKit::Bond::SINGLE);
  }
  if (closeRing && nAtoms >= 3) {
    mol.addBond(nAtoms - 1, 0u, RDKit::Bond::SINGLE);
  }
}

void putI32(std::string &s, int32_t v) {
  uint32_t u = static_cast<uint32_t>(v);
  for (int i = 0; i < 4; ++i) {
    s.push_back(static_cast<char>((u >> (8 * i)) & 0xff));
  }
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size == 0) return 0;

  // Main input: bytes passed unchanged as the pickle string (same mapping
  // as the reference harness).
  std::string serializedMolString(reinterpret_cast<const char *>(data), size);

  // Shape of the pre-populated molecule is derived from the input without
  // altering the pickle bytes.
  unsigned int nPre = 1 + (data[size - 1] % 8);
  bool closeRing = (data[size - 1] & 0x80) != 0;

  // 1) New route: re-entrant depickle into a NON-EMPTY molecule
  //    (directMap=false, bookmark lookup path in _addRingInfoFromPickle,
  //    _addAtomFromPickle and _addBondFromPickle).
  try {
    RDKit::RWMol pre;
    buildBaseMol(pre, nPre, closeRing);
    RDKit::MolPickler::molFromPickle(serializedMolString,
                                     static_cast<RDKit::ROMol *>(&pre));
    // Re-entrant use: depickle the same bytes again into the now-larger mol.
    RDKit::MolPickler::molFromPickle(serializedMolString,
                                     static_cast<RDKit::ROMol *>(&pre));
  } catch (...) {
  }

  // 2) Same bookmark path, but with a harness-emitted header that forces
  //    version < 7000 (explicit bond-index list -> getBondWithBookmark) and
  //    one forcing version >= 7000 (getBondBetweenAtoms path). The fuzz
  //    bytes are spliced in starting at numAtoms.
  if (size >= 4) {
    static const int32_t kMajors[2] = {6, 13};
    for (int v = 0; v < 2; ++v) {
      std::string hdr;
      putI32(hdr, static_cast<int32_t>(0xDEADBEEF));  // endian id
      putI32(hdr, 0);                                 // VERSION tag
      putI32(hdr, kMajors[v]);                        // major
      putI32(hdr, 0);                                 // minor
      putI32(hdr, 0);                                 // patch
      // Skip the PoC-style 20-byte header if present so the body lines up.
      size_t off = (size > 20 && data[0] == 0xef && data[1] == 0xbe &&
                    data[2] == 0xad && data[3] == 0xde)
                       ? 20
                       : 0;
      hdr.append(reinterpret_cast<const char *>(data) + off, size - off);
      try {
        RDKit::RWMol pre;
        buildBaseMol(pre, nPre, closeRing);
        RDKit::MolPickler::molFromPickle(hdr,
                                         static_cast<RDKit::ROMol *>(&pre));
      } catch (...) {
      }
    }
  }

  // 3) Anchor: the reference harness's call into an empty molecule.
  try {
    RDKit::ROMol result;
    RDKit::MolPickler::molFromPickle(serializedMolString, result);
  } catch (...) {
  }

  return 0;
}