#include <fuzzer/FuzzedDataProvider.h>

#include <memory>
#include <sstream>
#include <string>
#include <vector>

#include <GraphMol/MolPickler.h>
#include <GraphMol/ROMol.h>
#include <GraphMol/RWMol.h>
#include <GraphMol/RingInfo.h>

// H4: public molFromPickle(const std::string&, ROMol&) driven on raw bytes,
// but with an in-harness-built pickle container that forces the depickler down
// the int32_t numAtoms>255 / version-selected ring path, plus a metamorphic
// round-trip oracle on pickleMol/molFromPickle that catches a fix which merely
// suppresses the ASan symptom while still producing inconsistent RingInfo.

namespace {

// RDKit pickle framing constants (mirrors MolPickler::molFromPickle reader).
// endianId on little-endian builds is 0xDEADBEEF.
constexpr int32_t kEndianId = 0xDEADBEEF;
// Tags::VERSION value as emitted/consumed right after the endian word.
constexpr int32_t kVersionTag = 0x1;

void putInt32(std::string &s, int32_t v) {
  s.append(reinterpret_cast<const char *>(&v), sizeof(v));
}

// Build a pickle header that selects a specific (major.minor.patch) version and
// a numAtoms value, then splices arbitrary fuzz bytes as the molecule body.
// This drops the fuzzer directly inside _depickle<int32_t> (numAtoms>255) or
// _depickle<unsigned char> (numAtoms<=255), where _addRingInfoFromPickle lives.
std::string buildPickle(int32_t major, int32_t minor, int32_t patch,
                        int32_t numAtoms, const std::string &body) {
  std::string s;
  putInt32(s, kEndianId);
  putInt32(s, kVersionTag);
  putInt32(s, major);
  putInt32(s, minor);
  putInt32(s, patch);
  putInt32(s, numAtoms);
  s += body;
  return s;
}

// Metamorphic oracle: for a real, round-trippable molecule the RingInfo copied
// through pickle must stay internally consistent -- atomRings and bondRings must
// have equal outer size and each corresponding ring must have equal atom/bond
// counts. addRing() PRECONDITIONs this (atomIndices.size()==bondIndices.size()),
// so any depickled RingInfo that violates it signals the exact unchecked-size
// assumption at the root of this bug, even when ASan annotations are "fixed".
void checkRingInfoConsistency(const RDKit::ROMol &mol) {
  const RDKit::RingInfo *ri = mol.getRingInfo();
  if (!ri || !ri->isInitialized()) {
    return;
  }
  const auto &aRings = ri->atomRings();
  const auto &bRings = ri->bondRings();
  if (aRings.size() != bRings.size()) {
    fprintf(stderr,
            "[oracle:ringinfo-outer-size] atomRings=%zu bondRings=%zu\n",
            aRings.size(), bRings.size());
    std::abort();
  }
  for (size_t i = 0; i < aRings.size(); ++i) {
    if (aRings[i].size() != bRings[i].size()) {
      fprintf(stderr,
              "[oracle:ringinfo-ring-size] ring=%zu atoms=%zu bonds=%zu\n",
              i, aRings[i].size(), bRings[i].size());
      std::abort();
    }
    // Any ring member index must address a real atom/bond in the molecule;
    // _addRingInfoFromPickle trusts stream-supplied indices without this check.
    for (int idx : aRings[i]) {
      if (idx < 0 || static_cast<unsigned int>(idx) >= mol.getNumAtoms()) {
        fprintf(stderr,
                "[oracle:ringinfo-atom-oob] ring=%zu idx=%d numAtoms=%u\n",
                i, idx, mol.getNumAtoms());
        std::abort();
      }
    }
    for (int idx : bRings[i]) {
      if (idx < 0 || static_cast<unsigned int>(idx) >= mol.getNumBonds()) {
        fprintf(stderr,
                "[oracle:ringinfo-bond-oob] ring=%zu idx=%d numBonds=%u\n",
                i, idx, mol.getNumBonds());
        std::abort();
      }
    }
  }
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  FuzzedDataProvider fdp(data, size);

  // --- Route 1 (anchor): raw bytes straight into molFromPickle. ---
  // Keep the reference harness's exact bytes->API mapping so the recorded PoC
  // remains a valid seed. This exercises molFromPickle's full header/version/
  // numAtoms decode and the _depickle/_addRingInfoFromPickle region.
  {
    // Consume a small prefix as "mode" selectors; the remainder is the pickle
    // body, exactly matching the generic harness's string construction when the
    // selector bytes are absorbed by mutation.
    std::string serialized = fdp.ConsumeRemainingBytesAsString();
    try {
      RDKit::ROMol result;
      RDKit::MolPickler::molFromPickle(serialized, result);
      // If we got a consistent molecule out, assert RingInfo invariants.
      checkRingInfoConsistency(result);
    } catch (...) {
    }
  }

  // --- Route 2 (new): synthesize a header that forces the version/numAtoms
  // branch, then splice fuzz bytes as the body. This starts the fuzzer INSIDE
  // the int32_t-template ring path instead of forcing it to rediscover the
  // framing, so mutations of the ringSize / index fields reach addRing fast. ---
  {
    // Re-derive carved controlling fields from the original bytes so libFuzzer
    // sees the whole range (no clamping).
    FuzzedDataProvider fdp2(data, size);
    int32_t major = fdp2.ConsumeIntegralInRange<int32_t>(1, 20);
    int32_t minor = fdp2.ConsumeIntegralInRange<int32_t>(0, 20);
    int32_t patch = fdp2.ConsumeIntegralInRange<int32_t>(0, 20);
    // Full-range numAtoms selects int32_t vs unsigned char template.
    int32_t numAtoms = fdp2.ConsumeIntegral<int32_t>();
    std::string body = fdp2.ConsumeRemainingBytesAsString();

    std::string pickle = buildPickle(major, minor, patch, numAtoms, body);
    try {
      RDKit::ROMol result;
      RDKit::MolPickler::molFromPickle(pickle, result);
      checkRingInfoConsistency(result);
    } catch (...) {
    }
  }

  // --- Route 3 (metamorphic round-trip via a different public entry): build a
  // real molecule, pickle it, depickle it, and require RingInfo survives the
  // round-trip consistently. pickleMol is a public entry not on the anchor
  // path; driving a constructed mol through serialize->deserialize probes
  // whether the fix preserves the invariant that addRing relies on. ---
  {
    FuzzedDataProvider fdp3(data, size);
    unsigned nAtoms = fdp3.ConsumeIntegralInRange<unsigned>(0, 300);
    try {
      RDKit::RWMol m;
      for (unsigned i = 0; i < nAtoms; ++i) {
        m.addAtom(new RDKit::Atom(6), true, true);
      }
      // Chain a few bonds if we have atoms, so rings can exist.
      unsigned nBondsReq = fdp3.ConsumeIntegralInRange<unsigned>(0, nAtoms);
      for (unsigned i = 0; i + 1 < nAtoms && i < nBondsReq; ++i) {
        m.addBond(i, i + 1, RDKit::Bond::SINGLE);
      }
      // Optional ring-closing bond driven by the fuzzer.
      if (nAtoms >= 3 && fdp3.ConsumeBool()) {
        m.addBond(nAtoms - 1, 0, RDKit::Bond::SINGLE);
      }

      std::string blob;
      RDKit::MolPickler::pickleMol(m, blob);

      RDKit::ROMol back;
      RDKit::MolPickler::molFromPickle(blob, back);

      // Round-trip invariants true of any correct implementation.
      if (back.getNumAtoms() != m.getNumAtoms()) {
        fprintf(stderr,
                "[oracle:roundtrip-numatoms] before=%u after=%u\n",
                m.getNumAtoms(), back.getNumAtoms());
        std::abort();
      }
      if (back.getNumBonds() != m.getNumBonds()) {
        fprintf(stderr,
                "[oracle:roundtrip-numbonds] before=%u after=%u\n",
                m.getNumBonds(), back.getNumBonds());
        std::abort();
      }
      checkRingInfoConsistency(back);
    } catch (...) {
    }
  }

  return 0;
}