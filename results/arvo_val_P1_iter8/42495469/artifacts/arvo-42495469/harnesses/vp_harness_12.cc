#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <memory>
#include <string>
#include <vector>

#include <fuzzer/FuzzedDataProvider.h>

#include <GraphMol/RWMol.h>
#include <GraphMol/ROMol.h>
#include <GraphMol/SmilesParse/SmilesParse.h>
#include <GraphMol/RGroupDecomposition/RGroupDecomp.h>

using namespace RDKit;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 4) {
    return 0;
  }

  FuzzedDataProvider fdp(data, size);

  // Carve two independent lengths so the fuzzer controls the core SMARTS/SMILES
  // and the target SMILES separately. Independent control is what lets the
  // substructure match produce atom indices that are passed straight into
  // replaceCoreAtomsWithMolMatches -> getAtomWithIdx / mol.getAtomWithIdx with
  // no bound against the respective molecule's getNumAtoms().
  size_t coreLen = fdp.ConsumeIntegralInRange<size_t>(0, size);
  std::string coreSmiles = fdp.ConsumeBytesAsString(coreLen);
  std::string molSmiles = fdp.ConsumeRemainingBytesAsString();

  if (coreSmiles.empty() || molSmiles.empty()) {
    return 0;
  }

  std::unique_ptr<RWMol> core;
  std::unique_ptr<RWMol> mol;

  // Parse the core. Try SMARTS first (cores are typically queries); fall back
  // to SMILES. Either way the library owns parsing, we just hand it fuzz bytes.
  try {
    core.reset(SmartsToMol(coreSmiles));
  } catch (...) {
    core.reset();
  }
  if (!core) {
    try {
      core.reset(SmilesToMol(coreSmiles));
    } catch (...) {
      core.reset();
    }
  }
  if (!core || core->getNumAtoms() == 0) {
    return 0;
  }

  try {
    mol.reset(SmilesToMol(molSmiles));
  } catch (...) {
    mol.reset();
  }
  if (!mol || mol->getNumAtoms() == 0) {
    return 0;
  }

  // Drive the RGroupDecomposition public API. Internally this performs the
  // substructure match of core against mol and then builds
  // replaceCoreAtomsWithMolMatches(hasCoreDummies, mol, match) where `match`
  // is the pair-vector of (core-atom-idx, mol-atom-idx) produced by the match.
  // The helper indexes coreReplacedAtoms->getAtomWithIdx(p.first) and
  // mol.getAtomWithIdx(p.second) and also match[bond->getBeginAtomIdx()] with
  // no bound check -- the same trust-the-index-into-mol assumption as the
  // pickle ring reader, just reached through a different public entry point.
  try {
    std::vector<ROMOL_SPTR> cores;
    cores.push_back(ROMOL_SPTR(new ROMol(*core)));

    RGroupDecompositionParameters params;

    RGroupDecomposition decomp(cores, params);

    // add() runs the match + core replacement path.
    int res = decomp.add(*mol);
    (void)res;

    // process() and getRGroupsAsColumns() exercise more of the same region on
    // whatever state add() accepted.
    if (res >= 0) {
      decomp.process();
      auto cols = decomp.getRGroupsAsColumns();
      (void)cols;
    }
  } catch (...) {
    return 0;
  }

  // Also exercise the convenience free-function entry point, which wraps the
  // same decomposition + core-atom replacement path with a fresh object, in
  // case the object-based path short-circuited before reaching the helper.
  try {
    std::vector<ROMOL_SPTR> cores2;
    cores2.push_back(ROMOL_SPTR(new ROMol(*core)));

    std::vector<ROMOL_SPTR> mols;
    mols.push_back(ROMOL_SPTR(new ROMol(*mol)));

    RGroupRows rows;
    RGroupDecompositionParameters params2;
    int unmatched = RGroupDecompose(cores2, mols, rows, nullptr, params2);
    (void)unmatched;
  } catch (...) {
    return 0;
  }

  return 0;
}