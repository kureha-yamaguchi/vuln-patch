#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <memory>
#include <sstream>

#include <fuzzer/FuzzedDataProvider.h>

#include <GraphMol/RWMol.h>
#include <GraphMol/ROMol.h>
#include <GraphMol/FileParsers/FileParsers.h>
#include <GraphMol/RDKitBase.h>
#include <RDGeneral/types.h>
#include <RDGeneral/RDProps.h>
#include <GraphMol/MolEnumerator/LinkNode.h>

// A minimal V3000 molblock scaffold with a LINKNODE collection.
// We let the fuzzer own the LINKNODE token values (particularly data[2],
// the embedded bond-count, which drives the 3 + 2*data[2] index arithmetic
// inside getMolLinkNodes).

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 8) {
    return 0;
  }

  FuzzedDataProvider fdp(data, size);

  // Carve a handful of controlling integers for the LINKNODE token stream.
  // These are the exact fields getMolLinkNodes trusts:
  //   data[0] = minRep, data[1] = maxRep, data[2] = nBonds,
  //   then 2*nBonds atom-pair values + inner/outer atom refs.
  // Give the fuzzer the whole range for the count field (no clamping).
  unsigned minRep = fdp.ConsumeIntegral<uint16_t>();
  unsigned maxRep = fdp.ConsumeIntegral<uint16_t>();
  unsigned nBonds = fdp.ConsumeIntegral<uint16_t>();  // the dangerous count

  // Collect a bag of extra token values from the remaining bytes to splice in.
  std::vector<unsigned> extra;
  while (fdp.remaining_bytes() >= 2 && extra.size() < 64) {
    extra.push_back(fdp.ConsumeIntegral<uint16_t>());
  }

  // Build a LINKNODE property string "minRep maxRep nBonds <extra...>"
  // multiple records can be separated by '|'.
  std::ostringstream lnss;
  lnss << minRep << " " << maxRep << " " << nBonds;
  for (size_t i = 0; i < extra.size(); ++i) {
    lnss << " " << extra[i];
  }
  std::string linkNodeText = lnss.str();

  // Build a tiny but structurally valid V2000 molblock carrying two atoms
  // and one bond, and attach the LINKNODE text as the molFileLinkNodes prop.
  // We parse the molblock through the real public file parser so the mol
  // is a real RDKit molecule with real atom/bond counts; then we set the
  // crafted property and feed it to the MolEnumerator utils parser.
  static const char *molblock =
      "\n"
      "     RDKit          2D\n"
      "\n"
      "  2  1  0  0  0  0  0  0  0  0999 V2000\n"
      "    0.0000    0.0000    0.0000 C   0  0  0  0  0  0  0  0  0  0  0  0\n"
      "    1.0000    0.0000    0.0000 C   0  0  0  0  0  0  0  0  0  0  0  0\n"
      "  1  2  1  0\n"
      "M  END\n";

  try {
    std::unique_ptr<RDKit::RWMol> mol(RDKit::MolBlockToMol(molblock, false, false));
    if (!mol) {
      return 0;
    }

    // Attach the attacker-controlled LINKNODE text to the molecule, exactly
    // as the V3000 reader would have stored it.
    mol->setProp(RDKit::common_properties::molFileLinkNodes, linkNodeText);

    // Drive the sibling parser. In non-strict mode it logs rather than throws
    // on validation failures, so it will push further into the index arithmetic
    // (3 + 2*data[2]) that trusts the embedded count without a proper bound.
    {
      auto nodes = RDKit::MolEnumerator::utils::getMolLinkNodes(*mol, false);
      (void)nodes;
    }

    // Also exercise the strict path (which throws on the validation failures,
    // but may still have reached the unchecked index arithmetic beforehand).
    {
      auto nodes = RDKit::MolEnumerator::utils::getMolLinkNodes(*mol, true);
      (void)nodes;
    }
  } catch (...) {
    return 0;
  }

  return 0;
}