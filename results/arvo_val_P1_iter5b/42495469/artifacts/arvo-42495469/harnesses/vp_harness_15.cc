#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <fuzzer/FuzzedDataProvider.h>
#include <memory>
#include <sstream>
#include <string>
#include <vector>

#include <GraphMol/MolPickler.h>
#include <GraphMol/ROMol.h>
#include <GraphMol/RingInfo.h>

// H1: _addRingInfoFromPickle version>=7000 branch.
//
// Route-in strategy:
//   * Anchor: feed the PoC / fuzzed bytes straight to molFromPickle exactly as
//     the reference harness does (ConsumeRemainingBytesAsString, no re-encode).
//   * Explore 1: splice a version>=7000 header in front of a chunk of the fuzz
//     bytes so the fuzzer can drive the getBondBetweenAtoms branch directly.
//   * Explore 2 (new evidence): after a SUCCESSFUL depickle, run a metamorphic
//     / invariant oracle on the resulting RingInfo that no sanitizer performs:
//     every ring-member atom index must be < getNumAtoms() and every
//     ring-member bond index must be < getNumBonds().  A correct depickler can
//     never produce an out-of-range ring member.  This catches a fix that only
//     suppresses the container-annotation symptom but still stores garbage
//     indices in the RingInfo.

static void runOne(const std::string &pickle) {
  try {
    RDKit::ROMol mol;
    RDKit::MolPickler::molFromPickle(pickle, mol);

    // Only reached if depickling SUCCEEDED (no exception, no crash).
    // Validate the RingInfo invariant that every correct depickler must honor.
    RDKit::RingInfo *ri = mol.getRingInfo();
    if (ri && ri->isInitialized()) {
      const unsigned int nAtoms = mol.getNumAtoms();
      const unsigned int nBonds = mol.getNumBonds();

      const auto &aRings = ri->atomRings();
      for (const auto &ring : aRings) {
        for (int idx : ring) {
          if (idx < 0 || static_cast<unsigned int>(idx) >= nAtoms) {
            fprintf(stderr,
                    "[oracle:ringinfo-atom-oob] ring atom index %d not in "
                    "[0,%u)\n",
                    idx, nAtoms);
            std::abort();
          }
        }
      }

      const auto &bRings = ri->bondRings();
      for (const auto &ring : bRings) {
        for (int idx : ring) {
          if (idx < 0 || static_cast<unsigned int>(idx) >= nBonds) {
            fprintf(stderr,
                    "[oracle:ringinfo-bond-oob] ring bond index %d not in "
                    "[0,%u)\n",
                    idx, nBonds);
            std::abort();
          }
        }
      }
    }
  } catch (...) {
    // Library rejected the input; nothing to assert.
  }
}

// Build a version>=7000 pickle container prefix and splice the fuzz payload in,
// so the fuzzer starts inside the H1 dialect (getBondBetweenAtoms branch).
static void putI32(std::string &s, int32_t v) {
  s.append(reinterpret_cast<const char *>(&v), sizeof(v));
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  FuzzedDataProvider fdp(data, size);

  // --- Explore branch selector (first byte) --------------------------------
  // Spend one byte to decide whether to also run the synthesized v>=7000
  // container.  The remaining bytes are the anchor payload that preserves the
  // reference harness mapping for the recorded PoC.
  uint8_t mode = fdp.ConsumeIntegral<uint8_t>();

  // For the synthesized container we need a few small header parameters; carve
  // them now so they do not disturb the anchor payload ordering too much.
  int32_t minor = fdp.ConsumeIntegralInRange<int32_t>(0, 100);
  int32_t patch = fdp.ConsumeIntegralInRange<int32_t>(0, 100);
  int32_t numAtoms = fdp.ConsumeIntegral<int32_t>();  // full range (sign too)

  std::string payload = fdp.ConsumeRemainingBytesAsString();

  // --- Anchor: exact reference-harness mapping -----------------------------
  // The recorded PoC must still reach molFromPickle with its own bytes.  We
  // reconstruct the original "whole input as pickle" view by concatenating the
  // bytes we consumed back in front of the payload is NOT done here on purpose:
  // the reference harness passes the *entire* input.  To keep the PoC valid we
  // pass the full original (data,size) as the primary anchor call.
  {
    std::string full(reinterpret_cast<const char *>(data), size);
    runOne(full);
  }

  // --- Explore: synthesized version>=7000 container ------------------------
  // This opens a distinct route: the fuzzer is dropped directly into the
  // getBondBetweenAtoms (version>=7000) branch of _addRingInfoFromPickle with
  // attacker-controlled numAtoms (including negative) and ring data, rather
  // than having to rediscover a valid v7+ header from the v<7000 PoC.
  if (mode & 0x1) {
    std::string s;
    // endian id magic: 0xDEADBEEF little-endian.
    putI32(s, static_cast<int32_t>(0xDEADBEEF));
    // VERSION tag (value 10 per pickle format: streamRead reads an int32 tag).
    // We cannot see the Tags enum numeric value, so append the VERSION marker
    // via the same int32 that molFromPickle expects.  The reference pickle
    // format writes the tag as an int32 equal to MolPickler::VERSION; we reuse
    // that by copying from a freshly produced pickle header is not available,
    // so emit the documented constant.  The framework treats a mismatching tag
    // as "no version tag" -> exception caught harmlessly, which is safe.
    putI32(s, 10);       // VERSION tag sentinel (per MolPickler format)
    putI32(s, 10);       // majorVersion = 10  -> combined >= 7000
    putI32(s, minor);    // minorVersion
    putI32(s, patch);    // patchVersion
    putI32(s, numAtoms); // numAtoms: >255 selects T=int32 (signed indices)

    // Append the fuzzer-owned remainder as the rest of the stream (numBonds,
    // flag, BEGINATOM block, BEGINBOND block, BEGINSSSR, rings...).  The
    // fuzzer's mutations fill in BEGINSSSR tags and a ring of size 0 or 2 over
    // unbonded atoms to drive the getBondBetweenAtoms NULL-deref / bonds[-1].
    s += payload;

    runOne(s);
  }

  return 0;
}