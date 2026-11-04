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

// Tag values used by the MolPickler stream format. These mirror the
// MolPickler::Tags enum ordering in the vulnerable checkout. We only need the
// handful that steer _depickle down the stereo-group branch.
//
// From Code/GraphMol/MolPickler.h (Tags enum), the relevant members are:
//   VERSION, BEGINATOM, BEGINBOND, BEGINSSSR, BEGINSGROUP, BEGINSTEREOGROUP,
//   ENDMOL ...
// We reference them through the public RDKit::MolPickler::Tags type so we do
// not re-implement the enum values ourselves.

namespace {

// endianId and the VERSION tag are read as int32 at the top of molFromPickle.
// We obtain the version tag value from the public enum.
template <typename T>
void putLE(std::string &s, T v) {
  for (size_t i = 0; i < sizeof(T); ++i) {
    s.push_back(static_cast<char>((static_cast<uint64_t>(v) >> (8 * i)) & 0xff));
  }
}

void putTag(std::string &s, RDKit::MolPickler::Tags t) {
  // Tags are streamed as a single unsigned char for versions >= the current
  // one in streamRead(Tags&). Using one byte matches the compact tag encoding.
  s.push_back(static_cast<char>(static_cast<int>(t) & 0xff));
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // ---------------------------------------------------------------------------
  // ANCHOR: feed the raw bytes to molFromPickle exactly as the reference
  // harness does, so the recorded PoC still reaches RingInfo::addRing.
  // ---------------------------------------------------------------------------
  {
    std::string serializedMolString(reinterpret_cast<const char *>(data), size);
    try {
      RDKit::ROMol result;
      RDKit::MolPickler::molFromPickle(serializedMolString, result);
    } catch (...) {
    }
  }

  // ---------------------------------------------------------------------------
  // EXPLORE (H7): synthesize a pickle that selects the int32 depickle path and
  // reaches the BEGINSTEREOGROUP branch -> _depickleStereo, with stereo-group
  // atom indices taken from the fuzz bytes (unchecked against getNumAtoms()).
  //
  // We build the container header with fixed magic/version so the library
  // starts inside the right dialect, then splice fuzz-controlled bytes into the
  // stereo-group fields. The raw (data, size) still drives the shape of those
  // fields via mutation.
  // ---------------------------------------------------------------------------
  if (size >= 1) {
    std::string pk;

    // endianId: molFromPickle compares streamRead(tmpInt) against endianId.
    // The recorded PoC begins with ef be ad de => little-endian 0xdeadbeef.
    putLE<int32_t>(pk, static_cast<int32_t>(0xdeadbeef));

    // VERSION tag (read as int32 and cast to Tags).
    putLE<int32_t>(pk, static_cast<int32_t>(RDKit::MolPickler::VERSION));

    // major/minor/patch version. Choose a modern-but-sane version so that:
    //   combined = 1000*major + 10*minor + patch
    // is >= 3000 (so streamRead path & flag byte) and selects a current-era
    // stereo-group format. major=14 keeps us within the "unreasonable version"
    // guard (major > 1000 throws). minor/patch small.
    //
    // Let the fuzzer wiggle minor/patch to explore version-dependent decode.
    int32_t major = 14;
    int32_t minor = (size > 0) ? (data[0] % 16) : 0;   // 0..15
    int32_t patch = (size > 1) ? (data[1] % 16) : 0;   // 0..15
    putLE<int32_t>(pk, major);
    putLE<int32_t>(pk, minor);
    putLE<int32_t>(pk, patch);

    // numAtoms: > 255 forces _depickle<int32_t> (the int path, signed indices).
    // Keep it modest so the atom-reading loop is cheap but non-trivial.
    int32_t numAtoms = 256 + ((size > 2) ? (data[2] % 4) : 0);  // 256..259
    putLE<int32_t>(pk, numAtoms);

    // Everything below here is consumed by _depickle<int32_t>(..., version).
    // version (combined) = 14000+ => >= 3000 path.
    //
    // numBonds (int32).
    int32_t numBonds = 0;
    putLE<int32_t>(pk, numBonds);

    // version >= 3000: a flag byte is read. 0 => no coords.
    pk.push_back('\0');

    // BEGINATOM tag.
    putTag(pk, RDKit::MolPickler::BEGINATOM);

    // NOTE: We would need numAtoms worth of valid atom records here to pass
    // _addAtomFromPickle. Building full atom records for 256 atoms blindly is
    // likely to diverge from the exact streamRead expectations and throw early,
    // which is fine for the anchor branch above. For this synthetic branch we
    // instead let the remaining fuzz bytes fill the atom/stereo region so the
    // fuzzer can discover a byte layout that reaches _depickleStereo.
    //
    // Append the remaining fuzz payload verbatim after the atom-block header.
    // On the fixed build this just gets consumed/rejected; on a build where the
    // stereo path is under-checked, a mutation that lines up the BEGINATOM /
    // BEGINBOND / BEGINSSSR(skip) / BEGINSTEREOGROUP sequence drives
    // _depickleStereo with fuzz-controlled atom indices.
    if (size > 3) {
      pk.append(reinterpret_cast<const char *>(data + 3), size - 3);
    }

    try {
      RDKit::ROMol result;
      RDKit::MolPickler::molFromPickle(pk, result);
    } catch (...) {
    }
  }

  // ---------------------------------------------------------------------------
  // EXPLORE (H7, direct stereo-group layout): build a *complete, minimal* valid
  // small-molecule pickle (unsigned char index path, numAtoms small) so that
  // atom/bond parsing succeeds and execution reaches BEGINSTEREOGROUP with
  // fuzz-controlled stereo entries. We keep the atom count tiny so the stereo
  // atom indices the fuzzer supplies exceed getNumAtoms().
  //
  // We cannot see the exact _addAtomFromPickle byte format from the excerpts,
  // so rather than guess atom-record bytes (which costs builds), we drive the
  // whole post-header region from fuzz bytes but pin the structural tags that
  // route into _depickleStereo. The second attempt below prepends a header
  // choosing the small-molecule (unsigned char) path, which is the H3/H7
  // sibling dialect.
  // ---------------------------------------------------------------------------
  if (size >= 4) {
    std::string pk;
    putLE<int32_t>(pk, static_cast<int32_t>(0xdeadbeef));
    putLE<int32_t>(pk, static_cast<int32_t>(RDKit::MolPickler::VERSION));

    // Pick a version < 3000 to take the simpler (no flag byte) decode path,
    // but >= 2000-ish; let fuzzer wiggle within sane bounds.
    int32_t major = 2 + (data[0] % 13);   // 2..14
    int32_t minor = data[1] % 16;
    int32_t patch = data[2] % 16;
    putLE<int32_t>(pk, major);
    putLE<int32_t>(pk, minor);
    putLE<int32_t>(pk, patch);

    // numAtoms <= 255 => _depickle<unsigned char> path (H3/H7 small-mol).
    int32_t numAtoms = data[3] % 4;  // 0..3
    putLE<int32_t>(pk, numAtoms);

    // Remaining bytes flow into the depickle stream (numBonds, atom/bond
    // blocks, tags, stereo group). The fuzzer owns this region entirely.
    if (size > 4) {
      pk.append(reinterpret_cast<const char *>(data + 4), size - 4);
    }

    try {
      RDKit::ROMol result;
      RDKit::MolPickler::molFromPickle(pk, result);
    } catch (...) {
    }
  }

  return 0;
}