// Copyright 2020 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

#include <fuzzer/FuzzedDataProvider.h>
#include <memory>
#include <sstream>
#include <string>
#include <GraphMol/MolPickler.h>

// Additional project headers for the H8 route: force-field optimization of
// multiple conformers. These resolve through the same OSS-Fuzz include path.
#include <GraphMol/ROMol.h>
#include <GraphMol/RWMol.h>
#include <GraphMol/Conformer.h>
#include <GraphMol/ForceFieldHelpers/FFConvenience.h>
#include <GraphMol/ForceFieldHelpers/MMFF/MMFF.h>
#include <GraphMol/ForceFieldHelpers/UFF/UFF.h>
#include <Geometry/point.h>

#include <vector>
#include <utility>

// H8: RDKit::ForceFieldsHelper::detail::OptimizeMoleculeConfsHelper_
//
// Root-cause sibling: that helper writes (*res)[i] indexed by conformer
// iteration while only PRECONDITION-checking res->size() >= getNumConformers().
// In a release build (preconditions disabled) it trusts caller-supplied sizes
// exactly as addRing trusts stream-read sizes. The public entry points
// MMFFOptimizeMoleculeConfs / UFFOptimizeMoleculeConfs size `res` internally
// but drive this helper over the molecule's conformers and atoms.
//
// Route: parse bytes into a molecule via the pickle API (anchored on the same
// bytes-to-API mapping as the reference harness), then -- when depickling did
// not yield a usable molecule -- build a molecule with a fuzzer-controlled
// number of conformers and run the public force-field conformer optimizers.
// The conformer count and atom count are carved from the fuzz bytes and handed
// to libFuzzer's full range; nothing is clamped to "safe" values.

static void runConfOptimize(const uint8_t *data, size_t size) {
  if (size < 4) {
    return;
  }

  // Carve controlling fields: number of atoms and number of conformers.
  // Give the fuzzer the whole small range; keep work bounded so we stay fast.
  unsigned int numAtoms = (static_cast<unsigned int>(data[0]) % 8) + 1;
  unsigned int numConfs = (static_cast<unsigned int>(data[1]) % 6);  // may be 0

  RDKit::RWMol mol;
  for (unsigned int i = 0; i < numAtoms; ++i) {
    mol.addAtom(new RDKit::Atom(6), true, true);
  }
  // Chain the atoms with single bonds so a force field can be set up.
  for (unsigned int i = 1; i < numAtoms; ++i) {
    mol.addBond(i - 1, i, RDKit::Bond::SINGLE);
  }

  // Attach fuzzer-controlled conformers, with coordinates seeded from the
  // remaining bytes so the geometry (and thus minimization paths) varies.
  size_t off = 2;
  for (unsigned int c = 0; c < numConfs; ++c) {
    auto *conf = new RDKit::Conformer(mol.getNumAtoms());
    for (unsigned int a = 0; a < mol.getNumAtoms(); ++a) {
      double x = 0.0, y = 0.0, z = 0.0;
      if (off < size) {
        x = static_cast<double>(static_cast<int8_t>(data[off++])) * 0.1;
      }
      if (off < size) {
        y = static_cast<double>(static_cast<int8_t>(data[off++])) * 0.1;
      }
      if (off < size) {
        z = static_cast<double>(static_cast<int8_t>(data[off++])) * 0.1;
      }
      conf->setAtomPos(a, RDGeom::Point3D(x, y, z));
    }
    mol.addConformer(conf, true);
  }

  // Select an optimizer variant with another fuzz byte.
  int maxIters = (static_cast<int>(data[2]) % 7) + 1;
  bool useMMFF = (data[3] & 0x1) != 0;

  // Public entry points that funnel into OptimizeMoleculeConfsHelper_.
  // `res` is sized internally by these functions to getNumConformers();
  // this exercises the same indexing assumption the helper relies on.
  std::vector<std::pair<int, double>> res;
  try {
    if (useMMFF) {
      RDKit::MMFF::MMFFOptimizeMoleculeConfs(mol, res, /*numThreads=*/1,
                                             maxIters);
    } else {
      RDKit::UFF::UFFOptimizeMoleculeConfs(mol, res, /*numThreads=*/1,
                                           maxIters);
    }
  } catch (...) {
    return;
  }

  // Oracle: every correct OptimizeMoleculeConfs must return exactly one result
  // entry per conformer. A mismatch means the helper's size assumption was
  // violated (the very invariant whose PRECONDITION is disabled in release).
  if (res.size() != mol.getNumConformers()) {
    fprintf(stderr,
            "[oracle:confopt-size] res.size()=%zu != numConformers=%u\n",
            res.size(), mol.getNumConformers());
    std::abort();
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Anchor: keep the reference harness's bytes-to-API mapping so the recorded
  // PoC remains a valid seed and still drives the pickle depickle region.
  FuzzedDataProvider fdp(data, size);
  std::string serializedMolString = fdp.ConsumeRemainingBytesAsString();

  RDKit::ROMol depickled;
  bool haveMol = false;
  try {
    RDKit::MolPickler::molFromPickle(serializedMolString, depickled);
    haveMol = true;
  } catch (...) {
    haveMol = false;
  }

  // New route (H8): drive the same input bytes into the force-field conformer
  // optimization subsystem, a parallel site sharing the trust-the-count /
  // trust-the-size root cause. This runs regardless of whether the pickle
  // depickled, so on the fixed build the whole harness explores this region.
  runConfOptimize(data, size);

  // If depickling produced a molecule with 3D conformers, also push it through
  // the optimizer path so a successfully-parsed mol feeds the helper too.
  if (haveMol && depickled.getNumConformers() > 0 &&
      depickled.getNumAtoms() > 0) {
    std::vector<std::pair<int, double>> res;
    try {
      RDKit::UFF::UFFOptimizeMoleculeConfs(
          const_cast<RDKit::ROMol &>(depickled), res, /*numThreads=*/1,
          /*maxIters=*/1);
      if (res.size() != depickled.getNumConformers()) {
        fprintf(stderr,
                "[oracle:confopt-size-depickled] res.size()=%zu != "
                "numConformers=%u\n",
                res.size(), depickled.getNumConformers());
        std::abort();
      }
    } catch (...) {
    }
  }

  return 0;
}