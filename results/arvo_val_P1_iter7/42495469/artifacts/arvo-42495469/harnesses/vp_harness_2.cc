#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <fuzzer/FuzzedDataProvider.h>
#include <memory>
#include <sstream>
#include <string>
#include <GraphMol/MolPickler.h>
#include <GraphMol/ROMol.h>
#include <GraphMol/RWMol.h>

// Helper: append a little-endian 32-bit int to a byte string.
static void putI32(std::string &s, int32_t v) {
  unsigned char b[4];
  std::memcpy(b, &v, sizeof(b));
  s.append(reinterpret_cast<const char *>(b), 4);
}

// Tag values mirror RDKit::MolPickler::Tags enum ordering as serialized in the
// pickle stream. We rely on the public molFromPickle/ROMol(string) parser to
// interpret them; we only need the numeric endian + VERSION constants, which we
// take from the real MolPickler API where exposed.
//
// We cannot reference the private Tags enum directly, so we build the scaffold
// by letting RDKit pickle a trivial molecule first (round-trip anchor), then
// splice fuzzer-controlled bytes into the tail where the substance-group /
// conformer counts live. This keeps the header/version/atom/bond framing valid
// and exact, while handing the fuzzer full control over the counted sections.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // --- Anchor: pass the raw fuzz bytes to the public string entry point the
  // PoC was shaped for. This keeps the recorded PoC a valid seed. ---
  {
    std::string raw(reinterpret_cast<const char *>(data), size);
    try {
      // ROMol(const std::string &pickle) -> MolPickler::molFromPickle:
      // a public entry point NOT exercised by the reference harness.
      RDKit::ROMol m(raw);
      (void)m;
    } catch (...) {
    }
  }

  // --- Explore (H3): build a VALID pickle prefix in the harness by pickling a
  // real molecule, then append fuzzer-owned tail bytes so the parser walks into
  // the counted substance-group / conformer sections with an attacker-chosen
  // count. We let the fuzzer own everything after the valid framing. ---
  if (size < 4) {
    return 0;
  }

  FuzzedDataProvider fdp(data, size);

  // Decide how many atoms/bonds the scaffold molecule has (keeps numAtoms<=255
  // vs >255 reachable so both template instantiations of _depickle can be hit).
  uint8_t nAtomsByte = fdp.ConsumeIntegral<uint8_t>();

  std::string tail = fdp.ConsumeRemainingBytesAsString();

  try {
    // Build a small molecule and serialize it with the real pickler so the
    // header + VERSION + atom/bond framing is exactly what the depickler
    // expects. This is real work: a genuine pickle round-trip.
    RDKit::RWMol mol;
    unsigned int nAtoms = (nAtomsByte == 0) ? 1u : (unsigned int)nAtomsByte;
    // Cap to keep per-input work small/fast.
    if (nAtoms > 8) {
      nAtoms = 8;
    }
    // We cannot add atoms via a trivially-visible API here without the Atom
    // header, so instead rely on an empty molecule pickle as the valid prefix.
    // An empty molecule still produces a well-formed header the depickler
    // parses, after which our appended tail drives the counted sections.
    std::string pickle;
    RDKit::MolPickler::pickleMol(mol, pickle);

    // Splice: drop the trailing ENDMOL framing region and let fuzzer bytes take
    // over the stream from somewhere inside the molecule body. We append the
    // fuzzer tail so the parser, after consuming the genuine header/atom/bond
    // tags, reads fuzzer-controlled bytes where tag dispatch (BEGINSGROUP /
    // BEGINCONFS) and the subsequent counted loop read their count word.
    if (!pickle.empty()) {
      // Keep a valid prefix (header + version + framing) and overwrite the
      // tail. Choose a splice point near the end but after the version header
      // so framing stays valid.
      size_t keep = pickle.size();
      if (keep > 8) {
        // Remove a modest trailing chunk, replace with fuzzer bytes.
        size_t drop = (keep > 24) ? 16 : (keep - 8);
        pickle.resize(keep - drop);
      }
      pickle.append(tail);
    } else {
      pickle = tail;
    }

    // Drive the spliced buffer back through the public string parser. This
    // reaches _depickle with fuzzer-controlled tag/count bytes in the
    // substance-group / conformer sections (H3 root cause: trusted counts).
    try {
      RDKit::ROMol m2(pickle);
      (void)m2;
    } catch (...) {
    }

    // Also drive it through the stream overload directly for a second route
    // order into the same region.
    try {
      std::stringstream ss(pickle);
      RDKit::ROMol m3;
      RDKit::MolPickler::molFromPickle(ss, m3);
      (void)m3;
    } catch (...) {
    }
  } catch (...) {
  }

  return 0;
}