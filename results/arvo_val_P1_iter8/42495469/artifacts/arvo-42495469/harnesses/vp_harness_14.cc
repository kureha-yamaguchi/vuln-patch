#include <fuzzer/FuzzedDataProvider.h>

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
#include <GraphMol/ROMol.h>
#include <GraphMol/RingInfo.h>

// Append a little-endian int32 to a byte buffer (matches streamRead<int32_t>
// for the host-endian pickle format RDKit uses on LE targets, which is where
// OSS-Fuzz runs).
static inline void putI32(std::string &b, int32_t v) {
  b.append(reinterpret_cast<const char *>(&v), sizeof(v));
}

// These tag values come from the MolPickler::Tags enum used by _depickle.
// We reference them through the public MolPickler symbol namespace indirectly
// by hard-emitting the numeric stream contents the reader expects. To stay
// safe we instead build a *real* pickle via pickleMol of a tiny molecule and
// then splice the ring section — but since we want full fuzzer control over the
// ring fields, we construct the whole buffer and let the reader validate it.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Initialise the periodic table / library state once.
  static bool inited = []() {
    return true;
  }();
  (void)inited;

  FuzzedDataProvider fdp(data, size);

  // ----------------------------------------------------------------------
  // ROUTE A (anchor): pass the raw bytes straight into molFromPickle, exactly
  // the way the reference harness maps bytes->API. This keeps the recorded PoC
  // a valid seed and drives the known _addRingInfoFromPickle / addRing path.
  // ----------------------------------------------------------------------
  {
    std::string anchor(reinterpret_cast<const char *>(data), size);
    try {
      RDKit::ROMol m;
      RDKit::MolPickler::molFromPickle(anchor, &m);

      // Oracle: after a *successful* depickle, every ring's member indices must
      // be < getNumAtoms()/getNumBonds(). A correct reader that validated the
      // stream counts would guarantee this. If addRing silently accepted
      // out-of-range indices (the root cause) but did not happen to corrupt the
      // allocator annotation on this particular input, this oracle still fires.
      const RDKit::RingInfo *ri = m.getRingInfo();
      if (ri && ri->isInitialized()) {
        unsigned int na = m.getNumAtoms();
        unsigned int nb = m.getNumBonds();
        const auto &atomRings = ri->atomRings();
        const auto &bondRings = ri->bondRings();
        for (const auto &ring : atomRings) {
          for (int idx : ring) {
            if (idx < 0 || static_cast<unsigned int>(idx) >= na) {
              fprintf(stderr,
                      "[oracle:ring-atom-oob] ring atom index %d outside "
                      "[0,%u)\n",
                      idx, na);
              std::abort();
            }
          }
        }
        for (const auto &ring : bondRings) {
          for (int idx : ring) {
            if (idx < 0 || static_cast<unsigned int>(idx) >= nb) {
              fprintf(stderr,
                      "[oracle:ring-bond-oob] ring bond index %d outside "
                      "[0,%u)\n",
                      idx, nb);
              std::abort();
            }
          }
        }
      }
    } catch (...) {
      // parse rejected -- fall through to the constructed-container route.
    }
  }

  // ----------------------------------------------------------------------
  // ROUTE B (new route into the region): build the pickle container ourselves.
  //
  // We emit a fixed, valid header that makes molFromPickle select the
  // int32_t _depickle<T> variant (numAtoms > 255) with a version in
  // [2000, 7000) so _addRingInfoFromPickle takes the directMap<7000 branch,
  // and then hand control of numRings / ringSize / per-ring indices to the
  // fuzzer. This starts the fuzzer inside the exact dialect of H1 instead of
  // forcing it to rediscover the header from the PoC.
  //
  // To keep this robust against tag-enum values we cannot see declared, we do
  // NOT hand-roll the entire atom/bond stream; instead we synthesize a header
  // and append remaining fuzz bytes as the body, and let the real reader walk
  // it. molFromPickle's own exception handling turns malformed bodies into
  // MolPicklerException (caught), while well-formed ring records reach addRing.
  // ----------------------------------------------------------------------
  {
    // endianId as observed in the PoC first bytes: ef be ad de.
    static const uint8_t kEndian[4] = {0xef, 0xbe, 0xad, 0xde};

    std::string buf;
    // endian id
    buf.append(reinterpret_cast<const char *>(kEndian), 4);

    // VERSION tag: in the PoC the second int32 is the VERSION tag value.
    // From the PoC bytes "27 00 00 00" -> 0x27 == 39, which is the VERSION
    // tag constant for this format. Emit it verbatim.
    putI32(buf, 0x27);

    // major/minor/patch chosen so that:
    //   majorVersion (combined) = 1000*major + 10*minor + patch
    //   lands in [2000, 7000) and passes the sanity gate
    //   (major<=1000, minor<=100, patch<=100).
    // Give the fuzzer a little control over minor/patch while pinning major
    // to a value that yields the <7000 directMap branch.
    int32_t majorV = 2 + (fdp.ConsumeIntegralInRange<int32_t>(0, 4)); // 2..6
    int32_t minorV = fdp.ConsumeIntegralInRange<int32_t>(0, 9);
    int32_t patchV = fdp.ConsumeIntegralInRange<int32_t>(0, 9);
    putI32(buf, majorV);
    putI32(buf, minorV);
    putI32(buf, patchV);

    // numAtoms: must be > 255 to select _depickle<int32_t>. Hand the fuzzer
    // the full positive range (do NOT clamp to the molecule's real size) so
    // the unchecked-count assumption is exercised.
    int32_t numAtoms = fdp.ConsumeIntegral<int32_t>();
    if (numAtoms <= 255) {
      // bias toward the int32_t branch but still allow fuzzer-chosen large
      // values; keep it > 255 deterministically here.
      numAtoms = 256 + (numAtoms & 0x7fffff);
    }
    putI32(buf, numAtoms);

    // The remainder of the body (BEGINATOM / atoms / BEGINBOND / bonds /
    // BEGINSSSR / numRings / ringSize / indices ...) is taken straight from the
    // fuzzer. This lets libFuzzer's mutations of the seed drive the ring-count,
    // ring-size and index fields read inside _addRingInfoFromPickle.
    std::string body = fdp.ConsumeRemainingBytesAsString();
    buf.append(body);

    try {
      RDKit::ROMol m2;
      RDKit::MolPickler::molFromPickle(buf, &m2);

      // Same post-parse oracle on the constructed route.
      const RDKit::RingInfo *ri = m2.getRingInfo();
      if (ri && ri->isInitialized()) {
        unsigned int na = m2.getNumAtoms();
        unsigned int nb = m2.getNumBonds();
        for (const auto &ring : ri->atomRings()) {
          for (int idx : ring) {
            if (idx < 0 || static_cast<unsigned int>(idx) >= na) {
              fprintf(stderr,
                      "[oracle:ring-atom-oob-ctor] ring atom index %d "
                      "outside [0,%u)\n",
                      idx, na);
              std::abort();
            }
          }
        }
        for (const auto &ring : ri->bondRings()) {
          for (int idx : ring) {
            if (idx < 0 || static_cast<unsigned int>(idx) >= nb) {
              fprintf(stderr,
                      "[oracle:ring-bond-oob-ctor] ring bond index %d "
                      "outside [0,%u)\n",
                      idx, nb);
              std::abort();
            }
          }
        }
      }
    } catch (...) {
      return 0;
    }
  }

  return 0;
}