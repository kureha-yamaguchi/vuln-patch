#include <fuzzer/FuzzedDataProvider.h>

#include <memory>
#include <sstream>
#include <string>

#include <GraphMol/MolPickler.h>

// H2: drive _addRingInfoFromPickle's version>=7000 branch, where ring bonds are
// derived via mol->getBondBetweenAtoms(atoms[j-1], atoms[j])->getIdx() with no
// bounds check on the stream-provided atom indices and no null-check on the
// returned Bond*. ringSize==0 also makes bonds[ringSize-1] write bonds[-1].
//
// We build a pickle container in-harness that forces the "current" dialect
// (major>=7 => computed version >= 7000) and splice fuzz bytes into the ring
// section so the fuzzer owns numRings, ringSize and the atom-index payload,
// while numAtoms (uchar vs int32 selector) is also fuzzer-controlled.

namespace {

// RDKit MolPickler tag values (from MolPickler.h Tags enum, stable ordering).
// These are read via streamRead as int32 for the first two header tags, and as
// the template type T for the section tags inside _depickle. We only need the
// handful that _depickle checks against.
//
// The enum values below mirror the public MolPickler::Tags definition. We use
// the symbolic constants rather than re-implementing any logic.
using RDKit::MolPickler;

// endianId sentinel the pickle header requires.
static const int32_t kEndianId = 0xDEADBEEF;

template <typename T>
void putLE(std::string &out, T v) {
  for (size_t i = 0; i < sizeof(T); ++i) {
    out.push_back(static_cast<char>((v >> (8 * i)) & 0xFF));
  }
}

// Append a tag. In _depickle, section tags are read with streamRead(ss, tag,
// version); for versions >= 7000 the Tags enum is serialized as int32.
void putTag(std::string &out, MolPickler::Tags tag) {
  putLE<int32_t>(out, static_cast<int32_t>(tag));
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  FuzzedDataProvider fdp(data, size);

  // --- Fuzzer-controlled selectors ---
  // numAtoms selects T: >255 => int32, <=255 => unsigned char. Give the whole
  // range so both dialects (H2 says both T=uchar and T=int32) are reachable.
  int32_t numAtoms = fdp.ConsumeIntegral<int32_t>();

  std::string pkl;

  // Header: endianId, VERSION tag, major/minor/patch.
  putLE<int32_t>(pkl, kEndianId);
  // VERSION tag value is fixed in the enum; the first entry of Tags is VERSION
  // per MolPickler. Use its integer value directly from the public enum.
  putLE<int32_t>(pkl, static_cast<int32_t>(MolPickler::VERSION));

  // major>=7 => computed version = 1000*major + 10*minor + patch >= 7000, the
  // branch under test. Keep within the sanity bounds (<=1000, <=100, <=100).
  int32_t majorVersion = 13;
  int32_t minorVersion = 0;
  int32_t patchVersion = 0;
  putLE<int32_t>(pkl, majorVersion);
  putLE<int32_t>(pkl, minorVersion);
  putLE<int32_t>(pkl, patchVersion);
  const int version = 1000 * majorVersion + 10 * minorVersion + patchVersion;

  // numAtoms (int32, read with streamRead(ss, numAtoms, majorVersion)).
  putLE<int32_t>(pkl, numAtoms);

  // _depickle reads numBonds (int32), then (version>=3000) a flags byte.
  int32_t numBonds = fdp.ConsumeIntegralInRange<int32_t>(0, 4);
  putLE<int32_t>(pkl, numBonds);
  // flags byte: no coords (clear high bit) to keep atom records simple.
  pkl.push_back(static_cast<char>(fdp.ConsumeIntegral<uint8_t>() & 0x7F));

  // BEGINATOM tag, then the raw atom records, then BEGINBOND, bond records,
  // then BEGINSSSR and the ring section. The atom/bond record encoding is
  // version-specific and complex; rather than hand-build valid records we let
  // the fuzzer supply the bytes between the tags, anchored by the exact tag
  // sequence so the parser stays in the right dialect and reaches the ring
  // code once the atom/bond loops consume their records.
  putTag(pkl, MolPickler::BEGINATOM);

  // Atom record payload: fuzzer owns it. _addAtomFromPickle consumes a
  // version-dependent number of bytes per atom; give it a generous chunk.
  {
    std::string atomBytes = fdp.ConsumeBytesAsString(
        fdp.ConsumeIntegralInRange<size_t>(0, 256));
    pkl += atomBytes;
  }

  putTag(pkl, MolPickler::BEGINBOND);
  {
    std::string bondBytes = fdp.ConsumeBytesAsString(
        fdp.ConsumeIntegralInRange<size_t>(0, 256));
    pkl += bondBytes;
  }

  // Ring section: this is the heart of H2.
  putTag(pkl, MolPickler::BEGINSSSR);

  // numRings and per-ring data are serialized with the template type T, which
  // depends on numAtoms. Build both encodings; pick based on numAtoms.
  const bool tIsInt32 = (numAtoms > 255);

  auto putT = [&](int64_t v) {
    if (tIsInt32) {
      putLE<int32_t>(pkl, static_cast<int32_t>(v));
    } else {
      pkl.push_back(static_cast<char>(static_cast<uint8_t>(v)));
    }
  };

  // numRings — fuzzer-controlled but bounded so we don't spin forever.
  int64_t numRings = fdp.ConsumeIntegralInRange<int64_t>(0, 8);
  putT(numRings);

  for (int64_t r = 0; r < numRings; ++r) {
    // ringSize — explicitly allow 0 to exercise bonds[ringSize-1] -> bonds[-1],
    // and small out-of-range atom indices to exercise the null getBondBetween-
    // Atoms return and OOB atom lookups.
    int64_t ringSize = fdp.ConsumeIntegralInRange<int64_t>(0, 16);
    putT(ringSize);
    // For version>=7000 only atom indices are stored in the stream; bonds are
    // derived. Emit ringSize atom indices, fuzzer-controlled (unclamped).
    for (int64_t j = 0; j < ringSize; ++j) {
      int64_t atomIdx;
      if (tIsInt32) {
        atomIdx = fdp.ConsumeIntegral<int32_t>();
      } else {
        atomIdx = fdp.ConsumeIntegral<uint8_t>();
      }
      putT(atomIdx);
    }
  }

  // Close out with ENDMOL so the depickle loop can terminate if it gets there.
  putTag(pkl, MolPickler::ENDMOL);

  try {
    RDKit::ROMol result;
    RDKit::MolPickler::molFromPickle(pkl, result);
  } catch (...) {
  }

  return 0;
}