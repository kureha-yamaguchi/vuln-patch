#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

#include <GraphMol/MolPickler.h>
#include <GraphMol/ROMol.h>

// H4: public entry RDKit::MolPickler::molFromPickle(const std::string&, ROMol*).
//
// Route taken:
//   - Build the pickle container header (endian id + VERSION tag + version
//     triple) IN THE HARNESS, then splice the fuzzed bytes straight after it so
//     the library starts inside the "modern" depickle dialect and the fuzzer's
//     mutations land directly on numAtoms / numRings / ringSize / per-ring index
//     fields, exactly the unchecked counts named in the root cause.
//   - The numAtoms field is carved explicitly from the first payload bytes and
//     given the full int range so the fuzzer can flip between the int32_t and
//     unsigned-char _depickle template instantiations (the >255 vs <=255 branch
//     in molFromPickle that selects which template the crash lives in).
//   - A metamorphic round-trip oracle (pickleMol -> molFromPickle) runs AFTER a
//     successful first depickle: this exercises MolPickler::pickleMol (a public
//     entry no accepted harness calls) and asserts an invariant no sanitizer
//     checks (atom/bond counts must survive a pickle round-trip).
//
// On the vulnerable build the anchored molFromPickle call reproduces the known
// container-overflow for the matching inputs; on a fixed build the whole harness
// runs, driving pickleMol + the round-trip oracle.

// These constants must match the on-disk pickle format the library expects.
// endianId is the first int32 of every RDKit pickle; VERSION is the tag that
// must follow it. We reproduce the header shape rather than re-implement the
// parser.
static const int32_t kEndianId = 0xDEADBEEF;  // matches PoC first 4 bytes
static const int32_t kVersionTag = 10;        // Tags::VERSION

static void putInt32(std::string &s, int32_t v) {
  s.append(reinterpret_cast<const char *>(&v), sizeof(v));
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 8) {
    return 0;
  }

  // Carve controlling fields from the fuzz bytes.
  // Byte-0 selects whether we rebuild a clean header (and thus steer the
  // numAtoms branch) or pass the raw bytes through verbatim (the PoC path:
  // the PoC already begins with ef be ad de = 0xDEADBEEF, so verbatim keeps
  // it a valid seed for this harness).
  uint8_t mode = data[0];

  std::string serialized;

  if ((mode & 0x1) == 0) {
    // Verbatim path: anchor on the exact bytes-to-API mapping of the reference
    // harness so the recorded PoC remains a valid, crashing seed.
    serialized.assign(reinterpret_cast<const char *>(data), size);
  } else {
    // Constructed-container path: emit a clean header, carve numAtoms from the
    // payload with the full int range, then splice the remaining fuzz bytes as
    // the body the depickler reads (counts, ring sizes, indices...).
    //
    // layout of carve bytes: [0]=mode, [1..4]=numAtoms, rest=body
    int32_t numAtoms = 0;
    std::memcpy(&numAtoms, data + 1, sizeof(int32_t));

    // version triple: keep it "reasonable" (<1000/<100/<100) so molFromPickle
    // does not throw on the version sanity check, and >=7 major so we land on
    // the modern _depickle template rather than V1. We derive minor/patch from
    // fuzz bytes within the allowed range so the fuzzer can still vary the
    // computed majorVersion (which selects the <7000 vs >=7000 ring branch).
    int32_t majorVersion = 7 + (data[5] % 3);          // 7..9
    int32_t minorVersion = data[6] % 100;              // 0..99
    int32_t patchVersion = data[7] % 100;              // 0..99

    putInt32(serialized, kEndianId);
    putInt32(serialized, kVersionTag);
    putInt32(serialized, majorVersion);
    putInt32(serialized, minorVersion);
    putInt32(serialized, patchVersion);
    // numAtoms read with majorVersion>=7000 -> int32_t sized read.
    putInt32(serialized, numAtoms);

    // Splice the rest of the fuzz bytes as the depickle body.
    const size_t header_consumed = 8;
    if (size > header_consumed) {
      serialized.append(reinterpret_cast<const char *>(data + header_consumed),
                        size - header_consumed);
    }
  }

  // --- Anchored call into the touched region (H4 public entry) ---
  bool firstOk = false;
  RDKit::ROMol mol;
  try {
    RDKit::MolPickler::molFromPickle(serialized, mol);
    firstOk = true;
  } catch (...) {
    firstOk = false;
  }

  if (!firstOk) {
    return 0;
  }

  // --- New route + metamorphic oracle ---
  // Call MolPickler::pickleMol (public entry not used by accepted harnesses):
  // re-serialize the mol we just depickled, then depickle again. A correct
  // pickle round-trip must preserve atom and bond counts. If it does not, that
  // is a wrong-output bug no sanitizer would catch. We only assert this when
  // both halves succeeded, so a library that legitimately refuses to re-pickle
  // (e.g. degenerate state) does not produce a false positive.
  unsigned int n0_atoms = mol.getNumAtoms();
  unsigned int n0_bonds = mol.getNumBonds();

  std::string repickled;
  bool reOk = false;
  RDKit::ROMol mol2;
  try {
    RDKit::MolPickler::pickleMol(mol, repickled);
    RDKit::MolPickler::molFromPickle(repickled, mol2);
    reOk = true;
  } catch (...) {
    reOk = false;
  }

  if (reOk) {
    unsigned int n1_atoms = mol2.getNumAtoms();
    unsigned int n1_bonds = mol2.getNumBonds();
    if (n1_atoms != n0_atoms) {
      fprintf(stderr,
              "[oracle:pickle-roundtrip-atoms] atom count changed across "
              "pickle round-trip: %u -> %u\n",
              n0_atoms, n1_atoms);
      std::abort();
    }
    if (n1_bonds != n0_bonds) {
      fprintf(stderr,
              "[oracle:pickle-roundtrip-bonds] bond count changed across "
              "pickle round-trip: %u -> %u\n",
              n0_bonds, n1_bonds);
      std::abort();
    }
  }

  return 0;
}