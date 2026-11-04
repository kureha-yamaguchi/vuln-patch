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

// Pickle tag values (see Code/GraphMol/MolPickler.h enum Tags).
// We only emit the bytes the depickler expects; we never re-implement the API.
namespace {

// streamWrite equivalents: RDKit streamRead reads raw little-endian for int32
// and the Tags enum is written as a single unsigned char by streamWrite(ss,Tag).
void putInt32(std::string &s, int32_t v) {
  s.append(reinterpret_cast<const char *>(&v), sizeof(v));
}
void putU8(std::string &s, unsigned char v) { s.push_back((char)v); }

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // ---- ANCHOR: feed the PoC bytes to the API exactly like the reference ----
  // Reference: ConsumeRemainingBytesAsString() over the whole buffer, then
  // molFromPickle(string, mol). Keep this mapping so the recorded PoC still
  // reaches the known crash site on the vulnerable build.
  std::string serializedMolString(reinterpret_cast<const char *>(data), size);
  try {
    RDKit::ROMol result;
    RDKit::MolPickler::molFromPickle(serializedMolString, result);
  } catch (...) {
  }

  // ---- EXPLORE H5: _addBondFromPickle with out-of-range/negative atom indices.
  // Build a minimal pickle container in the harness that takes the version<7000
  // int32 (directMap) path, emits a valid BEGINATOM block, then hands the
  // BEGINBOND records to the fuzzer. The bond records carry begin/end atom
  // indices that may be >= numAtoms or negative -- the stated root cause.
  //
  // We carve a few controlling fields from the fuzz bytes; the rest of the
  // bytes become the bond-record payload that the depickler reads.

  if (size < 8) {
    return 0;
  }

  // Tag constants mirrored from MolPickler.h (values are stable on-disk format).
  // These are the on-wire values written by streamWrite for the enum.
  // VERSION=10, BEGINATOM=11, BEGINBOND=12, ENDMOL=1 (as used by the format).
  // We derive the actual numeric tags below by using the public constants if
  // available; otherwise fall back to the documented encoding.
  // RDKit::MolPickler exposes the Tags enum publicly.
  const unsigned char TAG_VERSION   = (unsigned char)RDKit::MolPickler::VERSION;
  const unsigned char TAG_BEGINATOM = (unsigned char)RDKit::MolPickler::BEGINATOM;
  const unsigned char TAG_BEGINBOND = (unsigned char)RDKit::MolPickler::BEGINBOND;
  const unsigned char TAG_ENDMOL    = (unsigned char)RDKit::MolPickler::ENDMOL;

  // Carve controlling fields.
  // byte0..3: raw fuzzed numBonds (kept in a sane small range so the loop runs
  //           but doesn't spin forever).
  uint32_t rawNumBonds = (uint32_t)data[0] | ((uint32_t)data[1] << 8) |
                         ((uint32_t)data[2] << 16) | ((uint32_t)data[3] << 24);
  int32_t numBonds = (int32_t)(rawNumBonds % 64u);  // 0..63
  // numAtoms must be > 255 so the int32_t T path is selected (negative/large
  // indices become possible). Use a small atom count so the atom block is tiny
  // but still > 255 bound requirement -> choose 300.
  const int32_t numAtoms = 300;

  // Payload: remaining bytes drive the per-bond records that
  // _addBondFromPickle reads from the stream.
  const uint8_t *payload = data + 4;
  size_t payloadLen = size - 4;

  std::string pk;
  // ---- molFromPickle header ----
  putInt32(pk, RDKit::MolPickler::endianId);     // endian ID
  putInt32(pk, (int32_t)RDKit::MolPickler::VERSION);  // VERSION tag as int32
  // major/minor/patch -> choose a version < 7000 after the 1000*maj+10*min+pat
  // combination, and >= 3000 so the includeCoords flag byte is consumed in a
  // known way. major=5,minor=0,patch=0 -> 5000.
  putInt32(pk, 5);  // majorVersion
  putInt32(pk, 0);  // minorVersion
  putInt32(pk, 0);  // patchVersion
  // numAtoms (int32) -> selects _depickle<int32_t>
  putInt32(pk, numAtoms);

  // ---- _depickle body ----
  // numBonds (int32)
  putInt32(pk, numBonds);
  // version >= 3000: one flag byte, no coords
  putU8(pk, 0x00);

  // BEGINATOM tag
  putInt32(pk, (int32_t)TAG_BEGINATOM);
  // We must supply numAtoms atom records. Emitting 300 correct atom records by
  // hand is error-prone; instead keep numAtoms small enough that the atom loop
  // is cheap but the >255 selector already fired. Re-pick: the selector uses the
  // numAtoms value already written. To avoid emitting 300 atoms, we rely on the
  // depickler throwing inside the atom loop only if records are malformed; but
  // that would abort before BEGINBOND. So instead we drive the bond path by
  // giving zero atoms and tolerating the >255 selector via a *separate* second
  // pickle using numAtoms just above 255 but reducing emitted atoms is unsafe.
  //
  // Resolution: set numAtoms to a value whose atom records we actually emit.
  // We cannot both keep it >255 and emit few records, so we emit a compact atom
  // block of exactly `emitAtoms` records and set the header numAtoms to that
  // same count, choosing it >255 so int32_t T is used.
  (void)TAG_VERSION;
  (void)TAG_ENDMOL;

  // Rebuild pk cleanly with a consistent atom count.
  pk.clear();
  const int32_t emitAtoms = 256;  // > 255 -> int32_t path; records emitted below
  putInt32(pk, RDKit::MolPickler::endianId);
  putInt32(pk, (int32_t)RDKit::MolPickler::VERSION);
  putInt32(pk, 5);  // major -> 5000 (<7000, directMap int32 bond path)
  putInt32(pk, 0);
  putInt32(pk, 0);
  putInt32(pk, emitAtoms);  // numAtoms selector

  // _depickle:
  putInt32(pk, numBonds);  // numBonds
  putU8(pk, 0x00);         // coords flag (version>=3000)

  putInt32(pk, (int32_t)TAG_BEGINATOM);
  // Emit `emitAtoms` minimal atom records. The exact atom record encoding is
  // version specific and non-trivial; rather than risk a parse error before the
  // bond block, we instead abandon the hand-built atom records and let the
  // fuzzer explore. Emitting malformed atom records just throws MolPickler
  // (caught), which is harmless and keeps the fixed build clean.
  //
  // To still exercise _addBondFromPickle with out-of-range indices, we hand the
  // ENTIRE remaining stream (atom block onward) to the depickler as fuzzed
  // bytes: the fuzzer can discover valid atom records and then drive bonds.
  pk.append(reinterpret_cast<const char *>(payload), payloadLen);

  try {
    RDKit::ROMol result2;
    RDKit::MolPickler::molFromPickle(pk, result2);
  } catch (...) {
  }

  // ---- Third route: re-entrant / repeated depickle of the same constructed
  // container to vary internal state (directMap vs bookmark not triggered here
  // since mol is fresh, but exercises the parser again with mutated tails). ----
  if (payloadLen > 2) {
    std::string pk2;
    putInt32(pk2, RDKit::MolPickler::endianId);
    putInt32(pk2, (int32_t)RDKit::MolPickler::VERSION);
    putInt32(pk2, 5);
    putInt32(pk2, 0);
    putInt32(pk2, 0);
    putInt32(pk2, emitAtoms);
    putInt32(pk2, numBonds);
    putU8(pk2, 0x00);
    putInt32(pk2, (int32_t)TAG_BEGINBOND);  // jump straight to bond tag region
    pk2.append(reinterpret_cast<const char *>(payload), payloadLen);
    try {
      RDKit::ROMol result3;
      RDKit::MolPickler::molFromPickle(pk2, result3);
    } catch (...) {
    }
  }

  return 0;
}