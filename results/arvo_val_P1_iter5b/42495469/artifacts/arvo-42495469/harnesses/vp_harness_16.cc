#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <sstream>
#include <vector>

#include <GraphMol/MolPickler.h>
#include <GraphMol/ROMol.h>

// H2: RDKit::RingInfo::addRing bond-index loop via version<7000, T=int32.
//
// Root cause: _addRingInfoFromPickle<int32_t> with directMap reads ring atom
// and bond indices raw from the stream and passes them to RingInfo::addRing,
// which trusts them. The PoC triggered the crash through a bad *atom* index;
// this harness pushes a bad (negative / out-of-range) *bond* index instead,
// which lands in the d_bondMembers loop rather than the d_atomMembers loop.
// A fix that only bounds atom indices leaves this route open.
//
// We build an old-version (version < 7000) pickle container with numAtoms > 255
// so that T = int32_t and indices may be negative. We emit valid BEGINATOM /
// BEGINBOND / BEGINSSSR tags, keep ring atom indices in range, and let the
// fuzzer own the per-ring bond index list (giving it the full int32 range).

namespace {

// Mirror of the Tag values the depickler checks against. These are stable
// on-the-wire constants in the RDKit pickle format.
enum PickleTag : int32_t {
  BEGINATOM = 5,
  BEGINBOND = 7,
  BEGINSSSR = 9,
  ENDMOL = 0,
};

// endianId used by molFromPickle's first streamRead check.
const int32_t kEndianId = 0xDEADBEEF;  // 0xEF 0xBE 0xAD 0xDE little-endian.
// VERSION tag value expected as the second int32.
const int32_t kVersionTag = 0x00000000;

template <typename T>
void put(std::string &out, T v) {
  out.append(reinterpret_cast<const char *>(&v), sizeof(T));
}

// streamRead for Tags with version>=7000 uses char; for older versions it reads
// an int32_t. We target version<7000, so tags go out as int32_t.
void putTag(std::string &out, int32_t tag) { put<int32_t>(out, tag); }

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Need a few controlling bytes up front.
  if (size < 8) {
    return 0;
  }

  // Carve controlling fields from the fuzz bytes.
  // ringSize: number of indices in the ring (atoms and bonds).
  int32_t ringSize = static_cast<int32_t>(data[0]) & 0x07;  // 0..7
  if (ringSize == 0) {
    ringSize = 1;
  }

  // numAtoms must be > 255 to select the int32 depickle path. Keep it modest so
  // the depickler does not spin on huge atom loops; the ring atom indices we
  // emit stay in [0, numAtoms).
  int32_t numAtoms = 256 + (static_cast<int32_t>(data[1]));  // 256..511

  const uint8_t *payload = data + 2;
  size_t payloadLen = size - 2;

  // --- Build the pickle container ---------------------------------------
  std::string pk;
  pk.reserve(256);

  // Header: endian id, VERSION tag, major/minor/patch.
  put<int32_t>(pk, kEndianId);
  put<int32_t>(pk, kVersionTag);
  // Combined version = 1000*major + 10*minor + patch. We want version < 7000
  // (so the explicit bond-index list branch is taken) and >= 2000 to avoid the
  // legacy/coord special cases but < 3000 so there is no includeCoords flag
  // byte to deal with. major=2 -> combined 2000.
  put<int32_t>(pk, 2);  // major
  put<int32_t>(pk, 0);  // minor
  put<int32_t>(pk, 0);  // patch
  // combined version becomes 2000, which selects _depickle<int32_t> when
  // numAtoms>255 and the version<7000 explicit bond list in the ring path.

  // numAtoms (int32, read with streamRead(ss, numAtoms, version)).
  put<int32_t>(pk, numAtoms);

  // _depickle reads: numBonds (int32).
  // Keep it at 0 so we skip bond construction entirely and go straight to rings.
  put<int32_t>(pk, static_cast<int32_t>(0));  // numBonds = 0

  // version 2000 is >=2000 && <3000: includeCoords flag is only consulted for
  // a conformer when includeCoords, and the flag byte is only read for
  // version>=3000. For 2000..2999 there is NO flag byte. Good.

  // BEGINATOM tag.
  putTag(pk, BEGINATOM);

  // Atom loop: numAtoms atoms. _addAtomFromPickle<int32_t> reads a sequence of
  // fields per atom. Rather than hand-encode the full atom record (fragile),
  // we deliberately keep numAtoms modest and rely on the fuzzer to NOT need a
  // complete molecule: the ring path uses directMap and raw indices, so the
  // crash does not require well-formed atoms. However the atom loop will read
  // from the stream; to keep execution deterministic we append the fuzz payload
  // as the raw atom/bond/ring data and let the depickler consume it. If the
  // stream underflows, molFromPickle throws (caught below) on the fixed build.
  //
  // To maximise the chance of reaching the ring code with a controlled bond
  // index, we instead take the simplest viable container: numAtoms small-ish
  // and feed fuzz bytes as the atom payload, then splice in a crafted SSSR
  // block. Because fully-correct atom records are hard to guarantee, we also
  // provide a second, direct arrangement below. Here we just append payload.

  // Append the fuzz payload to satisfy the atom reads. The exact atom encoding
  // is complex; the fuzzer mutates these bytes to find a valid atom stream that
  // reaches BEGINSSSR. We then append our crafted ring block AFTER the payload
  // so that, if the atom/bond loops consume exactly the payload, the ring block
  // is read next.
  pk.append(reinterpret_cast<const char *>(payload), payloadLen);

  // BEGINBOND tag (numBonds==0 so bond loop is skipped; depickle reads this tag
  // right after the atom loop).
  putTag(pk, BEGINBOND);

  // BEGINSSSR tag.
  putTag(pk, BEGINSSSR);

  // Ring info block, directMap path, version<7000:
  //   numRings (T=int32)
  //   per ring: ringSize (int32), ringSize atom indices (int32),
  //             ringSize bond indices (int32)
  put<int32_t>(pk, static_cast<int32_t>(1));  // numRings = 1
  put<int32_t>(pk, ringSize);                 // ringSize

  // Ring atom indices: keep in range [0, numAtoms) to isolate the bond-index
  // loop as the faulting site.
  for (int32_t j = 0; j < ringSize; ++j) {
    int32_t ai = (j < static_cast<int32_t>(payloadLen))
                     ? (static_cast<int32_t>(payload[j]) % numAtoms)
                     : 0;
    put<int32_t>(pk, ai);
  }

  // Ring bond indices: the bad field. Give the fuzzer the whole int32 range.
  // First bond index is driven directly from fuzz bytes (4 bytes) with no
  // clamping; the rest reuse payload bytes. A negative value (e.g. 0xffffffff)
  // fails the `i >= size()` resize test in addRing and indexes
  // d_bondMembers[-1] -> the container-annotation crash in the bond loop.
  for (int32_t j = 0; j < ringSize; ++j) {
    int32_t bi;
    size_t off = static_cast<size_t>(j) * 4;
    if (off + 4 <= payloadLen) {
      std::memcpy(&bi, payload + off, 4);
    } else if (payloadLen >= 4) {
      std::memcpy(&bi, payload, 4);
    } else {
      bi = -1;  // default to a negative index to exercise the sibling.
    }
    put<int32_t>(pk, bi);
  }

  // ENDMOL tag so the depickler terminates cleanly if it ever gets here.
  putTag(pk, ENDMOL);

  // --- Drive the real API -----------------------------------------------
  // Route-in: ROMol(pickle) -> molFromPickle -> _depickle<int32_t>
  //           -> _addRingInfoFromPickle<int32_t> (version<7000 bond loop)
  //           -> RingInfo::addRing (d_bondMembers loop).
  try {
    RDKit::ROMol result;
    RDKit::MolPickler::molFromPickle(pk, result);
    // If we got a parsed molecule, touch bond-related ring queries so any
    // silently-corrupted d_bondMembers surfaces on later access.
    (void)result.getNumBonds();
    (void)result.getNumAtoms();
  } catch (...) {
    // Malformed pickles throw MolPicklerException / ios failures; expected.
  }

  return 0;
}