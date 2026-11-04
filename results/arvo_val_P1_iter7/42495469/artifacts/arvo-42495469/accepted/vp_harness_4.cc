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

// H4: RDKit::MolPickler::molFromPickle
//
// Anchor: feed the raw fuzz bytes to molFromPickle(std::string, ROMol&) exactly
// as the reference harness does (no prefix, no re-encode) so the recorded PoC
// stays a valid seed and reproduces the known _addRingInfoFromPickle route.
//
// Explore: after the anchored call, if a molecule was successfully parsed,
// drive the SAME parsed state through a new route not exercised by the existing
// set -- the std::istream overload molFromPickle(std::istream&, ROMol*) and the
// re-pickle / round-trip path (pickleMol -> molFromPickle). This surfaces
// siblings where numAtoms selects the int32_t vs unsigned char template and
// where unchecked counts propagate on a second depickle of our own output.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // ---- ANCHOR: byte-to-API mapping identical to the reference harness ----
  FuzzedDataProvider fdp(data, size);
  std::string serializedMolString = fdp.ConsumeRemainingBytesAsString();

  RDKit::ROMol parsed;
  bool parsedOk = false;
  try {
    RDKit::MolPickler::molFromPickle(serializedMolString, parsed);
    parsedOk = true;
  } catch (...) {
    parsedOk = false;
  }

  // ---- EXPLORE ROUTE A: the istream overload directly on the same bytes ----
  // This is a distinct public entry point (molFromPickle(std::istream&,ROMol*))
  // that constructs the stream itself; drives the same unchecked numAtoms /
  // ringSize fields through _depickle/_addRingInfoFromPickle via a different
  // call into the region.
  try {
    std::stringstream ss(serializedMolString);
    RDKit::ROMol viaStream;
    RDKit::MolPickler::molFromPickle(ss, &viaStream);
  } catch (...) {
  }

  // ---- EXPLORE ROUTE B: round-trip on a successfully parsed molecule ----
  // Re-pickle the parsed mol with pickleMol, then depickle our own output.
  // This re-enters molFromPickle on a well-formed-but-fuzzer-shaped pickle,
  // exercising the ring/atom-count template selection a second time, and lets
  // us assert a metamorphic relation that any correct implementation preserves.
  if (parsedOk) {
    try {
      std::string repickled;
      RDKit::MolPickler::pickleMol(parsed, repickled);

      RDKit::ROMol roundTrip;
      RDKit::MolPickler::molFromPickle(repickled, roundTrip);

      // Oracle: pickle/depickle must preserve atom and bond counts. A fix that
      // merely clamps indices in addRing without validating against the actual
      // molecule can leave count mismatches that no sanitizer flags.
      if (roundTrip.getNumAtoms() != parsed.getNumAtoms()) {
        fprintf(stderr,
                "[oracle:pickle-roundtrip-natoms] %u -> %u\n",
                parsed.getNumAtoms(), roundTrip.getNumAtoms());
        std::abort();
      }
      if (roundTrip.getNumBonds() != parsed.getNumBonds()) {
        fprintf(stderr,
                "[oracle:pickle-roundtrip-nbonds] %u -> %u\n",
                parsed.getNumBonds(), roundTrip.getNumBonds());
        std::abort();
      }

      // Idempotence: re-pickling the round-tripped molecule must produce an
      // identical byte stream (canonical serialization).
      std::string repickled2;
      RDKit::MolPickler::pickleMol(roundTrip, repickled2);
      if (repickled2 != repickled) {
        fprintf(stderr,
                "[oracle:pickle-idempotence] serialization not stable (%zu vs %zu bytes)\n",
                repickled.size(), repickled2.size());
        std::abort();
      }
    } catch (...) {
      // A round-trip of a successfully parsed molecule throwing is a logical
      // inconsistency in the pickler, but only report it as a distinct finding
      // if it is a RingInfo length-mismatch style corruption -- we cannot
      // distinguish cheaply here, so swallow to avoid false positives.
    }
  }

  return 0;
}