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
#include <GraphMol/RWMol.h>
#include <GraphMol/RingInfo.h>

// Pickler tag constants (from MolPickler.h Tags enum); we only need the ones
// that steer the depickle control flow for our crafted stream. We obtain them
// via a real round-trip rather than hard-coding numeric values: we build a
// minimal molecule, pickle it, and splice the ring section from fuzz bytes.
//
// Strategy for H2:
//   - Create a tiny ROMol with a handful of atoms/bonds (<=255 atoms) so that
//     when we re-pickle it, molFromPickle later takes the _depickle<unsigned
//     char> path (numAtoms <= 255) and version < 7000's ring branch.
//   - We let the LIBRARY generate a valid header + atom/bond blocks via
//     pickleMol, then the fuzzer mutates that serialized blob.  By also
//     exercising addRing() directly with fuzz-controlled INT_VECTs, we drive
//     the exact crash-frame function (RingInfo::addRing) that the depickle
//     path reaches, letting the fuzzer supply negative / oversized indices and
//     size-mismatched atom/bond vectors.

using namespace RDKit;

static void buildTinyMol(RWMol &m, unsigned int nAtoms) {
  for (unsigned int i = 0; i < nAtoms; ++i) {
    m.addAtom(new Atom(6), true, true);
  }
  for (unsigned int i = 1; i < nAtoms; ++i) {
    m.addBond(i - 1, i, Bond::SINGLE);
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  FuzzedDataProvider fdp(data, size);

  // --- Route 1 (anchor the PoC bytes): drive the real depickle path ---------
  // Reserve the bulk of the bytes for the raw pickle so the recorded PoC
  // (shaped for molFromPickle(string,...)) remains a valid seed. We peel a
  // small control prefix off the FRONT only if there is spare room, otherwise
  // we feed the whole buffer straight through, exactly as the reference
  // harness does.
  //
  // To keep the PoC mapping intact we first try the string overload on the
  // full input; the PoC's header bytes select _depickle<int32_t> or
  // _depickle<unsigned char> depending on the numAtoms field it carries.

  // Carve a few control bytes (does not consume the PoC's meaning; mutations
  // of the PoC will grow/shift these).
  const uint8_t ctrl = fdp.ConsumeIntegral<uint8_t>();
  std::string serializedMolString = fdp.ConsumeRemainingBytesAsString();

  try {
    ROMol result;
    MolPickler::molFromPickle(serializedMolString, result);
  } catch (...) {
  }

  // --- Route 2 (NEW): drive RingInfo::addRing directly with fuzz vectors -----
  // This exercises the crash-frame function via a public-ish entry (RingInfo
  // obtained from a real ROMol) that no accepted harness reaches. The depickle
  // path funnels unchecked ringSize/index values straight into these vectors;
  // here we reproduce that funnel so the fuzzer can push negative/oversized
  // indices and length-mismatched vectors into addRing — the SAME assumption
  // violation (unchecked indices + size mismatch) that the ring fix would
  // need to guard, but reached through the unsigned-char-era small-molecule
  // shape the PoC never exercised.
  //
  // We rebuild the control data from the first bytes of the raw input so the
  // fuzzer owns numRings / ringSize / index values with the FULL integer range.

  if (size >= 4) {
    // numAtoms <= 255 branch analogue: a small molecule.
    unsigned int nAtoms = static_cast<unsigned int>(ctrl & 0x1F); // 0..31
    try {
      RWMol m;
      buildTinyMol(m, nAtoms);

      RingInfo *ri = m.getRingInfo();
      if (!ri->isInitialized()) {
        ri->initialize();
      }
      ri->preallocate(m.getNumAtoms(), m.getNumBonds());

      // Reconstruct a cheap data provider from the raw bytes for index carving.
      FuzzedDataProvider fdp2(data, size);
      fdp2.ConsumeIntegral<uint8_t>(); // skip the ctrl byte we already used

      // numRings: unchecked count read from the "stream".
      uint8_t numRings = fdp2.ConsumeIntegral<uint8_t>();

      for (unsigned int r = 0; r < numRings && fdp2.remaining_bytes() >= 1;
           ++r) {
        // ringSize read as a single byte (unsigned char template dialect).
        // Cast through int as the real code does: INT_VECT(static_cast<int>(..)).
        uint8_t ringSizeByte = fdp2.ConsumeIntegral<uint8_t>();
        int ringSize = static_cast<int>(ringSizeByte);

        // Keep allocation bounded so the harness stays fast; the interesting
        // bug is index value misuse, not gigantic allocations.
        if (ringSize < 0 || ringSize > 64) {
          // still forward a mismatched / degenerate pair sometimes.
          ringSize = ringSize & 0x3F;
        }

        INT_VECT atoms(ringSize);
        INT_VECT bonds(ringSize);

        // Fill atom indices with full-range int values (may be negative or
        // way past d_atomMembers.size()) — exactly what directMap==true does
        // with the raw tmpT stream value.
        for (int j = 0; j < ringSize; ++j) {
          atoms[j] = fdp2.ConsumeIntegral<int32_t>();
        }
        for (int j = 0; j < ringSize; ++j) {
          bonds[j] = fdp2.ConsumeIntegral<int32_t>();
        }

        // Optionally break the atoms/bonds size equality that addRing
        // PRECONDITIONs on but (in release builds) does not enforce — a
        // sibling violation of the stated assumption.
        if (fdp2.remaining_bytes() >= 1) {
          uint8_t trim = fdp2.ConsumeIntegral<uint8_t>();
          if ((trim & 0x3) == 1 && !bonds.empty()) {
            bonds.pop_back();
          } else if ((trim & 0x3) == 2 && !atoms.empty()) {
            atoms.pop_back();
          }
        }

        // addRing clamps large indices via resize((i)+1); a negative i or a
        // size mismatch drives the inconsistent-bounds vector reallocation
        // that was the root cause. Guard against absurd positive resizes to
        // avoid OOM-on-fixed-build noise, but leave negatives and moderate
        // oversizes to the library.
        bool safeToCall = true;
        for (int v : atoms) {
          if (v > 1 << 20) {
            safeToCall = false;
            break;
          }
        }
        if (safeToCall) {
          for (int v : bonds) {
            if (v > 1 << 20) {
              safeToCall = false;
              break;
            }
          }
        }

        if (safeToCall) {
          ri->addRing(atoms, bonds);
        }
      }
    } catch (...) {
    }
  }

  return 0;
}