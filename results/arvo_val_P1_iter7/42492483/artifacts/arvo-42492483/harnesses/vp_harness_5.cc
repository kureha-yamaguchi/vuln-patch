#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <string>
#include <vector>

#include "fuzzer_temp_file.h"
#include "matio.h"

// H2: Mat_H5ReadNextReferenceData.
//
// Route in: open the MAT 7.3 (HDF5) buffer, read a MAT_C_STRUCT / MAT_C_CELL
// variable whose fields carry hdf5_ref > 0, so Mat_VarRead73's struct/cell
// branch recurses into Mat_H5ReadNextReferenceData, which computes sizes from
// field matvar metadata and feeds H5Dread with H5S_ALL -- the same
// dims/nbytes-vs-layout trust assumption as the PoC site, on a different
// caller.
//
// Anchor: we feed (data, size) to Mat_Open via a temp file EXACTLY like the
// reference harness, and walk every top-level variable reading all its data.
// That reproduces the PoC's path and, because Mat_VarReadDataAll on a struct
// or cell drives Mat_VarRead73's aggregate branches, it also reaches
// Mat_H5ReadNextReferenceData for reference-bearing fields/cells.
//
// We deliberately do NOT descend into child field/cell matvars (we never call
// Mat_VarGetStructFieldByName / Mat_VarGetCell and free their children), to
// avoid the unrelated library teardown SEGV in Mat_VarFree on half-built
// child variables. We only ever own and free the top-level matvar.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size == 0) {
    return 0;
  }

  // Same bytes-to-API mapping as the reference harness: write the fuzz input
  // verbatim to a temp file and hand that file to Mat_Open. No prefix is
  // consumed, no re-encoding; the recorded PoC stays valid.
  FuzzerTemporaryFile temp_file(data, size);

  mat_t *matfd = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
  if (matfd == nullptr) {
    return 0;
  }

  // Populate directory / rewind exactly as the reference harness does so the
  // MAT 7.3 container is in the same parsed state.
  size_t n = 0;
  Mat_GetDir(matfd, &n);
  Mat_Rewind(matfd);

  // Walk every top-level variable. For struct/cell variables containing
  // reference datasets, Mat_VarReadDataAll -> Mat_VarRead73 drives the
  // MAT_C_STRUCT / MAT_C_CELL branches, which call
  // Mat_H5ReadNextReferenceData on each field/cell whose hdf5_ref > 0 --
  // this is the H2 sibling site. We feed the whole input range to it without
  // clamping any controlling field.
  matvar_t *matvar = nullptr;
  while ((matvar = Mat_VarReadNextInfo(matfd)) != nullptr) {
    // Drive the deep read path (struct/cell reference datasets included).
    Mat_VarReadDataAll(matfd, matvar);

    // Exercise harmless metadata inspection on the read-back variable; this
    // keeps the parsed state driven without touching the fragile child
    // free path.
    Mat_VarGetSize(matvar);

    // Only free the top-level variable we own. Child field/cell pointers are
    // library-owned and are reclaimed by Mat_VarFree's recursive teardown of
    // this top-level handle; we never free them ourselves.
    Mat_VarFree(matvar);
    matvar = nullptr;
  }

  Mat_Close(matfd);
  return 0;
}