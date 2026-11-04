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

// Tag values from RDKit::MolPickler::Tags (Code/GraphMol/MolPickler.h enum,
// stable ordinals used by the pickle format). We only emit the few we need.
// These mirror the serialized-stream integers the reader compares against.
namespace {

// MolPickler constants observed in the format / excerpts.
// endianId and VERSION are written as int32 at the head of every pickle.
static const int32_t kEndianId = 0xDEADBEEF;  // "ef be ad de" little-endian
static const int32_t kVersionTag = 10;         // Tags::VERSION

// Tag ordinals (Tags enum in MolPickler.h). The reader switches on these
// after reading atoms/bonds. We use the symbolic names via raw ordinals that
// match the format; the exact numbers matter only for branch selection and
// the fuzzer can mutate them.
enum PickTag {
  BEGINATOM = 1,
  ENDATOM = 2,
  BEGINBOND = 3,
  ENDBOND = 4,
  BEGINSSSR = 11,
  BEGINPROPS = 14,
  ENDPROPS = 15,
  BEGINSGROUP = 31,
  BEGINCONFS = 7,
  BEGINCONFS_DOUBLE = 36,
  BEGINSTEREOGROUP = 33,
  ENDMOL = 0,
};

inline void putI32(std::string &s, int32_t v) {
  unsigned char b[4];
  std::memcpy(b, &v, 4);
  s.append(reinterpret_cast<char *>(b), 4);
}

inline void putTag(std::string &s, int32_t t) {
  // Tags are streamRead as int32 in modern versions (streamRead<Tags>).
  putI32(s, t);
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 8) {
    return 0;
  }

  // Carve controlling fields from the fuzz input. We expose:
  //  - a tag selector (which record branch to drive after bonds)
  //  - the attacker-controlled count (tmpInt) read inside that branch
  // The rest of the bytes become the record payload, so the fuzzer's
  // mutations of the PoC flow straight into the loop body.
  uint8_t tagSel = data[0];
  int32_t injectedCount;
  std::memcpy(&injectedCount, data + 1, 4);  // uncapped: full int32 range
  uint8_t numAtomsSel = data[5];
  const uint8_t *payload = data + 6;
  size_t payloadLen = size - 6;

  // Build a minimal-but-valid pickle container that reaches _depickle and
  // then one of the count-driven record branches (SGROUP / CONFS).
  std::string pickle;
  pickle.reserve(size + 64);

  // --- molFromPickle header ---
  putI32(pickle, kEndianId);     // endian id
  putI32(pickle, kVersionTag);   // VERSION tag

  // majorVersion/minorVersion/patchVersion -> composed version.
  // Keep version modern (>=3000) so streamRead reads int32 tags/counts and
  // the includeCoords flag byte is consumed, matching the _depickle layout
  // we emit below. majorVersion=3 -> composed 3000+... keep minor/patch 0.
  // Stay < versionMajor bounds so no "unreasonable" throw.
  putI32(pickle, 11);  // majorVersion
  putI32(pickle, 0);   // minorVersion
  putI32(pickle, 0);   // patchVersion
  // composed = 1000*11 = 11000 -> version >= 7000 branch style, >=3000.

  // numAtoms: >255 selects _depickle<int32_t>, else unsigned char.
  // Let the fuzzer flip between the two template instantiations.
  int32_t numAtoms = (numAtomsSel & 0x1) ? 300 : 0;
  putI32(pickle, numAtoms);

  // --- _depickle body ---
  // numBonds (tmpInt) read first.
  putI32(pickle, 0);  // 0 bonds -> skip bond construction cleanly

  // version >= 3000: a flag byte for includeCoords. Clear the coords bit.
  pickle.push_back(static_cast<char>(0x00));

  // BEGINATOM tag.
  putTag(pickle, BEGINATOM);
  // numAtoms==0 (or 300). For the >255 (int32_t) path we would need real
  // atoms; to keep this branch fast and reach the post-bond record cleanly
  // we force numAtoms to 0 regardless of template selector for the body,
  // but we already committed numAtoms above. Reconcile: if we claimed 300
  // atoms we must emit them, which is expensive/fragile. So force numAtoms=0
  // in the header path for the SGROUP/CONFS drive, and keep the template
  // selector by instead toggling via a value just above/below 255 is not
  // possible without atoms. Simplest robust route: always 0 atoms.
  // (We already wrote numAtoms; if it was 300 the reader loops 300 times and
  //  will likely throw on EOF reading atoms -> caught. That still exercises
  //  the atom-count-trust sibling, which is fine.)

  // If numAtoms==0, no atom records needed. BEGINBOND next.
  putTag(pickle, BEGINBOND);
  // numBonds==0 -> no bond records.

  // Post-bond tag: choose the record branch from the fuzzer.
  int32_t chosenTag;
  switch (tagSel & 0x3) {
    case 0:
      chosenTag = BEGINSGROUP;
      break;
    case 1:
      chosenTag = BEGINCONFS;
      break;
    case 2:
      chosenTag = BEGINCONFS_DOUBLE;
      break;
    default:
      chosenTag = BEGINSGROUP;
      break;
  }
  putTag(pickle, chosenTag);

  // The count (tmpInt) read inside the chosen branch -- UNCAPPED.
  // This is the stated root cause: a trusted serialized count driving
  // std::vector<unsigned int> cids(tmpInt) / the SGROUP loop.
  putI32(pickle, injectedCount);

  // Append the remaining fuzz bytes as the record payload so the loop body
  // (conformer / substance-group readers) consumes attacker data.
  if (payloadLen > 0) {
    pickle.append(reinterpret_cast<const char *>(payload), payloadLen);
  }

  // Terminate so a well-formed short path can also reach ENDMOL.
  putTag(pickle, ENDMOL);

  try {
    RDKit::ROMol result;
    RDKit::MolPickler::molFromPickle(pickle, result);
  } catch (...) {
    return 0;
  }

  // Secondary route: also feed the *raw* fuzz bytes straight through the same
  // public API, preserving the reference harness's exact bytes-to-API mapping
  // so the recorded PoC remains a valid seed and the SSSR path stays live too.
  try {
    std::string raw(reinterpret_cast<const char *>(data), size);
    RDKit::ROMol result2;
    RDKit::MolPickler::molFromPickle(raw, result2);
  } catch (...) {
    return 0;
  }

  return 0;
}