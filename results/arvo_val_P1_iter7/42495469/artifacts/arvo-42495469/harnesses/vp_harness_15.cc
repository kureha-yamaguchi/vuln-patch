#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

#include <GraphMol/MolPickler.h>

// Pickle tag values and format constants mirrored from the pickle stream layout
// described by MolPickler::_depickle / molFromPickle. We only EMIT raw bytes
// here to steer the real library parser down the conformer/substance-group
// branch; we never re-implement any parsing.
//
// endianId and VERSION are the first two int32 words checked in molFromPickle.
// These magic numbers come from the header bytes of the recorded PoC:
//   ef be ad de  -> 0xDEADBEEF (endianId)
//   00 00 00 00  -> VERSION tag value
static void putInt32(std::string &s, int32_t v) {
  unsigned char b[4];
  std::memcpy(b, &v, 4);
  s.append(reinterpret_cast<char *>(b), 4);
}

// Tags enum ordinals are not visible here; the PoC header shows the stream
// begins with endianId then the VERSION tag word (0). We reuse the PoC's own
// leading bytes verbatim as the fixed, known-good header prefix so the parser
// accepts the container, then splice fuzzer-owned bytes after it.
//
// PoC first bytes:
//   ef be ad de  00 00 00 00  27 00 00 00  00 00 ff fd  fc ff ff ca ...
// The 0xDEADBEEF endian id and the 0x00000000 VERSION tag are what matter to
// get past molFromPickle's first two checks; the rest of the header carries
// the version numbers and the numAtoms word.
static const unsigned char kPocHeader[] = {
    0xef, 0xbe, 0xad, 0xde, 0x00, 0x00, 0x00, 0x00, 0x27, 0x00, 0x00,
    0x00, 0x00, 0x00, 0xff, 0xfd, 0xfc, 0xff, 0xff, 0xca, 0x00, 0x01,
    0x00, 0x00, 0x00, 0x04, 0x00, 0xfa, 0x01, 0x00, 0x00, 0x00, 0xff};

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // ------------------------------------------------------------------
  // Route 1 (anchor): drive the raw fuzz bytes straight through the public
  // molFromPickle(string, ROMol*) entry exactly as the reference harness does.
  // This keeps the recorded PoC valid as a seed and re-enters the SSSR path
  // via _depickle -> _addRingInfoFromPickle for the known site.
  // ------------------------------------------------------------------
  {
    std::string serialized(reinterpret_cast<const char *>(data), size);
    try {
      RDKit::ROMol result;
      RDKit::MolPickler::molFromPickle(serialized, &result);
    } catch (...) {
    }
  }

  // ------------------------------------------------------------------
  // Route 2 (H3, new route): build a container that forces the parser INTO
  // _depickle's conformer / substance-group sections with an attacker-owned
  // count word, so the fuzzer explores those unchecked-count vector paths
  // (std::vector<unsigned int> cids(tmpInt), sgroup loop) rather than only the
  // SSSR ring path the PoC exercises.
  //
  // We prefix the fuzzer-controlled payload with the known-good PoC header so
  // molFromPickle accepts endianId + VERSION and reaches _depickle. The fuzzer
  // then owns everything after the header, including the section tag bytes and
  // the count words that size the conformer/sgroup vectors. We DO NOT clamp
  // those counts.
  // ------------------------------------------------------------------
  {
    std::string blob;
    blob.reserve(sizeof(kPocHeader) + size);
    blob.append(reinterpret_cast<const char *>(kPocHeader), sizeof(kPocHeader));
    // Splice the entire fuzz buffer after the fixed header. The fuzzer's
    // mutations of the PoC-derived bytes now drive numAtoms/numBonds and the
    // downstream section tags + count words directly, giving the conformer and
    // substance-group count fields the full input range.
    if (size > 0) {
      blob.append(reinterpret_cast<const char *>(data), size);
    }
    try {
      RDKit::ROMol result;
      RDKit::MolPickler::molFromPickle(blob, &result);
    } catch (...) {
    }
  }

  // ------------------------------------------------------------------
  // Route 3 (H3 variant): carve an explicit tiny-molecule header + an
  // explicit, fuzzer-owned section count, so we can reach _depickle's
  // conformer/sgroup loops even when the raw fuzz bytes don't happen to form a
  // valid atom/bond prelude. We reuse the PoC header prefix (endianId, VERSION
  // tag, version numbers) through numAtoms, then let fuzz bytes supply the
  // numBonds word and everything after. The key: the count that sizes
  // std::vector<unsigned int> cids(tmpInt) / the sgroup loop bound is taken
  // verbatim from fuzz input, unclamped.
  // ------------------------------------------------------------------
  if (size >= 8) {
    // Use the PoC header up through the version numbers, but override numAtoms
    // with a fuzzer-chosen value so _depickle<T> is selected either way.
    // The header layout (from the PoC): [endianId][VERSION tag][maj][min][patch]
    // occupies the first 20 bytes (5 int32 words), followed by the numAtoms
    // word. We keep those 20 bytes fixed and let the fuzzer own numAtoms and
    // the remainder.
    const size_t kFixedPrefix = 20; // 5 int32 words
    if (sizeof(kPocHeader) >= kFixedPrefix) {
      std::string blob;
      blob.append(reinterpret_cast<const char *>(kPocHeader), kFixedPrefix);

      // numAtoms: take from first 4 fuzz bytes (signed, unclamped) so both the
      // int32_t (>255) and unsigned char (<=255) template instantiations of
      // _depickle are reachable depending on the fuzzer's choice.
      int32_t numAtoms = 0;
      std::memcpy(&numAtoms, data, 4);
      putInt32(blob, numAtoms);

      // Everything else (numBonds word, atom/bond section tags, SSSR/SGROUP/
      // CONFS tags and their count words) comes straight from the fuzz buffer
      // after the 4 bytes we consumed for numAtoms. These feed _depickle's
      // tmpInt counts directly.
      blob.append(reinterpret_cast<const char *>(data + 4), size - 4);

      try {
        RDKit::ROMol result;
        RDKit::MolPickler::molFromPickle(blob, &result);
      } catch (...) {
      }
    }
  }

  return 0;
}