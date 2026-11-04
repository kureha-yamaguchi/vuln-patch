#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <sstream>
#include <vector>

#include <GraphMol/MolPickler.h>
#include <GraphMol/ROMol.h>
#include <GraphMol/Atom.h>
#include <GraphMol/Bond.h>

// Pickle tag values (mirror of RDKit::MolPickler::Tags ordering as serialized).
// We only emit the minimal structural tags needed to steer the parser into the
// BEGINBOND handling of _depickle / _addBondFromPickle. The fuzzer owns the
// bond record bytes.

namespace {

// Append a little-endian int32 to the byte vector (streamRead reads raw int32s
// for the version header fields, no byteswap on LE hosts).
void putInt32(std::vector<uint8_t> &v, int32_t x) {
  for (int i = 0; i < 4; ++i) v.push_back((x >> (8 * i)) & 0xff);
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Carve a controlling numAtoms selector + version from the first bytes so the
  // fuzzer can steer between the int32 (numAtoms > 255) and unsigned char
  // dialects, and so H5's bond records can reference out-of-range atoms.
  if (size < 8) return 0;

  // Controlling fields carved explicitly from the fuzz input.
  // numAtoms selects T: >255 => int32_t indices (signed, can be negative).
  int32_t numAtoms =
      (int32_t)((uint32_t)data[0] | ((uint32_t)data[1] << 8) |
                ((uint32_t)data[2] << 16) | ((uint32_t)data[3] << 24));
  // Clamp numAtoms into a small-but->255 band so we both exercise the int32
  // dialect and keep atom-parsing cheap; do NOT clamp the bond indices.
  int atomBlockCount = (int)((uint32_t)data[4] % 4);  // 0..3 real atoms emitted
  // Keep numAtoms above 255 to force T=int32_t (the signed/negative route).
  int32_t declaredNumAtoms = 256 + (numAtoms & 0x3f);  // 256..319

  // Pick a version. Keep below 7000 so the explicit bond list / addBond path is
  // taken rather than getBondBetweenAtoms. Use a modern-ish 3000-series format
  // so streamRead uses int-encoded fields and includeCoords flag applies.
  int32_t majorVersion = 4;  // -> combined >= 4000, < 7000 band after scaling
  int32_t minorVersion = (int32_t)(data[5] % 3);
  int32_t patchVersion = 0;
  // combined = 1000*major + 10*minor + patch  => ~4000..4020

  std::vector<uint8_t> buf;

  // --- molFromPickle header ---
  // endianId (0xdeadbeef) as int32
  putInt32(buf, (int32_t)0xdeadbeef);
  // VERSION tag as int32 (value 0x6000 per RDKit Tags::VERSION historical)
  // We must emit the exact VERSION tag; streamRead reads it as int32 and
  // compares to Tags::VERSION. Use the documented sentinel.
  putInt32(buf, (int32_t)RDKit::MolPickler::VERSION);
  putInt32(buf, majorVersion);
  putInt32(buf, minorVersion);
  putInt32(buf, patchVersion);
  // numAtoms (drives T selection in molFromPickle)
  putInt32(buf, declaredNumAtoms);

  // --- _depickle body ---
  // numBonds (int32) -- make the fuzzer able to loop bond records; derive from
  // input so there is at least one bond for H5, bounded for speed.
  int32_t numBonds = 1 + (int32_t)(data[6] % 4);  // 1..4 bonds
  putInt32(buf, numBonds);

  // version >= 3000 => one coords flag byte (clear high bit => no coords)
  buf.push_back((uint8_t)(data[7] & 0x7f));

  // BEGINATOM tag (int32) -- required or _depickle throws before bonds.
  putInt32(buf, (int32_t)RDKit::MolPickler::BEGINATOM);

  // We declared numAtoms=declaredNumAtoms but the _depickle loop iterates over
  // the numAtoms argument. molFromPickle passes the *declared* numAtoms into
  // _depickle, so it will try to read that many atom records. Emitting 256+
  // atom records is expensive; instead rely on the parser consuming raw bytes.
  //
  // To keep per-input work bounded and still reach BEGINBOND, we cannot
  // under-supply atoms (the loop would read past our data and hit EOF). So we
  // append the remaining fuzz bytes as the atom+bond payload and let the
  // stream's EOF exception terminate parsing gracefully inside the try/catch.
  //
  // The key route difference vs. the ring-info harness: we route the SAME bytes
  // through the BEGINBOND / _addBondFromPickle path by giving the parser a
  // valid structural header and then handing it the fuzzer-owned remainder as
  // atom and bond records.

  // Splice the remaining fuzz bytes (atom + bond record payload).
  for (size_t i = 8; i < size; ++i) buf.push_back(data[i]);

  std::string pickle(reinterpret_cast<const char *>(buf.data()), buf.size());

  RDKit::ROMol mol;
  try {
    RDKit::MolPickler::molFromPickle(pickle, mol);
  } catch (...) {
    return 0;
  }

  // ---- Oracle: every bond must reference atoms within range ----
  // Any correct depickle must produce a molecule whose bonds reference only
  // existing atoms. If _addBondFromPickle accepted an out-of-range or negative
  // atom index under directMap, this relation is violated even when no
  // sanitizer fires.
  unsigned int na = mol.getNumAtoms();
  for (RDKit::ROMol::BondIterator bi = mol.beginBonds(); bi != mol.endBonds();
       ++bi) {
    RDKit::Bond *b = *bi;
    if (!b) continue;
    unsigned int begIdx = b->getBeginAtomIdx();
    unsigned int endIdx = b->getEndAtomIdx();
    if (begIdx >= na || endIdx >= na) {
      fprintf(stderr,
              "[oracle:bond_atom_oob] bond references atom index out of range "
              "(begin=%u end=%u numAtoms=%u)\n",
              begIdx, endIdx, na);
      std::abort();
    }
    // Sanity: the atom pointers the bond reports must resolve.
    RDKit::Atom *ba = b->getBeginAtom();
    RDKit::Atom *ea = b->getEndAtom();
    if (!ba || !ea) {
      fprintf(stderr,
              "[oracle:bond_null_atom] bond has null begin/end atom pointer\n");
      std::abort();
    }
    if (ba->getIdx() >= na || ea->getIdx() >= na) {
      fprintf(stderr,
              "[oracle:bond_atom_idx_oob] bond atom pointer idx out of range "
              "(begin=%u end=%u numAtoms=%u)\n",
              ba->getIdx(), ea->getIdx(), na);
      std::abort();
    }
  }

  return 0;
}