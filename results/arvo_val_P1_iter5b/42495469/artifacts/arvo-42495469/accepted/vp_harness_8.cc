#include <fuzzer/FuzzedDataProvider.h>

#include <memory>
#include <sstream>
#include <string>
#include <vector>
#include <cstdint>
#include <cstddef>
#include <cstring>

#include <GraphMol/MolPickler.h>
#include <GraphMol/ROMol.h>
#include <GraphMol/RWMol.h>
#include <GraphMol/SubstanceGroup.h>
#include <GraphMol/FileParsers/FileParsers.h>

// These tag values mirror RDKit::MolPickler::Tags as used in the depickler.
// We don't re-implement the parser; we only emit the on-wire bytes that the
// real molFromPickle() consumes, so it takes the BEGINSGROUP branch and calls
// _getSubstanceGroupFromPickle<T> with indices we control.
//
// We cannot see the enum's numeric values in the excerpts, so we reconstruct
// the container from the PoC's structure: the anchored path (version header +
// numAtoms + BEGINATOM/BEGINBOND/BEGINSSSR/BEGINSGROUP tag sequence) is exactly
// what the fuzzer's mutations of the seed drive. To open the H6 route reliably
// we splice the SubstanceGroup section's controlling bytes from the fuzz input
// and let the fuzzer discover the correct tag encodings by mutating the seed,
// while we additionally consume any resulting molecule through getSubstanceGroups
// and MolToMolBlock -- a path no prior harness exercises.

static void helper_append_i32(std::string &s, int32_t v) {
  s.append(reinterpret_cast<const char *>(&v), sizeof(v));
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  FuzzedDataProvider fdp(data, size);

  // Carve a few controlling fields explicitly, giving libFuzzer the full range.
  // These are only used when we construct our own synthetic container; the
  // remaining bytes are passed through unchanged so the recorded PoC (which is
  // itself a full pickle) still flows into molFromPickle verbatim via the
  // "raw" branch below.
  const uint8_t mode = fdp.ConsumeIntegral<uint8_t>();

  std::string serialized;

  if ((mode & 0x1) == 0) {
    // RAW branch: behave like the reference harness so the seed PoC is a valid
    // input and the anchored crash path (BEGINSSSR -> _addRingInfoFromPickle)
    // remains reachable by mutation. The remaining bytes are the whole pickle.
    serialized = fdp.ConsumeRemainingBytesAsString();
  } else {
    // SYNTHETIC branch: build a container header that steers the parser toward
    // the SubstanceGroup section, and splice the fuzz bytes into the sgroup
    // records (the fields H6 reads without range checks).
    //
    // Header layout taken directly from molFromPickle():
    //   int32 endianId
    //   int32 VERSION tag
    //   int32 majorVersion, minorVersion, patchVersion
    //   int32 numAtoms
    //   ... then _depickle consumes numBonds/flags/tags...
    //
    // endianId and the VERSION tag value are not visible in the excerpt, so we
    // take them from the leading bytes of the fuzz input (the PoC begins with
    // ef be ad de = endianId, then the VERSION tag). This keeps the magic
    // correct when the fuzzer feeds / mutates the real seed.
    std::vector<uint8_t> prefix = fdp.ConsumeBytes<uint8_t>(8);
    serialized.append(reinterpret_cast<const char *>(prefix.data()),
                      prefix.size());

    // Version numbers: pick a version that supports SubstanceGroups (>= 5.0).
    int32_t majorVersion =
        static_cast<int32_t>(fdp.ConsumeIntegralInRange<int32_t>(5, 14));
    int32_t minorVersion =
        static_cast<int32_t>(fdp.ConsumeIntegralInRange<int32_t>(0, 100));
    int32_t patchVersion =
        static_cast<int32_t>(fdp.ConsumeIntegralInRange<int32_t>(0, 100));
    helper_append_i32(serialized, majorVersion);
    helper_append_i32(serialized, minorVersion);
    helper_append_i32(serialized, patchVersion);

    // numAtoms: let the fuzzer range freely, including > 255 (int32 encoding,
    // which permits negative/out-of-range indices in the sgroup records).
    int32_t numAtoms = fdp.ConsumeIntegral<int32_t>();
    helper_append_i32(serialized, numAtoms);

    // Everything after this point is the body consumed by _depickle:
    //   int32 numBonds
    //   (version>=3000) unsigned char flags
    //   tag BEGINATOM ... atoms ... tag BEGINBOND ... bonds ...
    //   tag BEGINSSSR? ... tag BEGINSGROUP count records ...
    // We hand the entire remaining fuzz buffer to the parser so the sgroup
    // records, tags and counts are all mutation-controlled -- this is the H6
    // field the fix must bound.
    std::string body = fdp.ConsumeRemainingBytesAsString();
    serialized.append(body);
  }

  if (serialized.empty()) {
    return 0;
  }

  // --- Anchored call: drive the bytes through the real depickler. ---
  RDKit::ROMol mol;
  try {
    RDKit::MolPickler::molFromPickle(serialized, mol);
  } catch (...) {
    return 0;
  }

  // --- New route: consume any SubstanceGroups the depickler accepted. ---
  // This is a public API no prior harness in the set calls. If the sgroup
  // section held out-of-range atom/bond indices (H6), these consumers index
  // the molecule's atom/bond arrays and will fault along a path distinct from
  // the anchored RingInfo::addRing crash.
  try {
    auto &sgroups = RDKit::getSubstanceGroups(mol);
    // Cross-check every stored SubstanceGroup index against the molecule it
    // claims to belong to. A correct depickler must never store an index that
    // is out of range for the parent molecule; if it does, that is the H6
    // sibling bug surfacing even when it does not crash a sanitizer directly.
    const unsigned int nAtoms = mol.getNumAtoms();
    const unsigned int nBonds = mol.getNumBonds();
    for (auto &sg : sgroups) {
      for (auto a : sg.getAtoms()) {
        if (a >= nAtoms) {
          fprintf(stderr,
                  "[oracle:sgroup-atom-oob] sgroup atom index %u >= numAtoms %u\n",
                  a, nAtoms);
          std::abort();
        }
      }
      for (auto pa : sg.getParentAtoms()) {
        if (pa >= nAtoms) {
          fprintf(stderr,
                  "[oracle:sgroup-parent-oob] sgroup parent atom index %u >= "
                  "numAtoms %u\n",
                  pa, nAtoms);
          std::abort();
        }
      }
      for (auto b : sg.getBonds()) {
        if (b >= nBonds) {
          fprintf(stderr,
                  "[oracle:sgroup-bond-oob] sgroup bond index %u >= numBonds %u\n",
                  b, nBonds);
          std::abort();
        }
      }
    }
  } catch (const std::exception &) {
    // getSubstanceGroups / accessors throwing is fine; not an oracle failure.
  } catch (...) {
  }

  // --- Second consumer: serialize to a mol block, exercising the full
  // atom/bond/sgroup walk on the just-depickled molecule. ---
  try {
    std::string block = RDKit::MolToMolBlock(mol);
    (void)block;
  } catch (...) {
  }

  return 0;
}