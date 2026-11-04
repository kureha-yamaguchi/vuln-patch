#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <string>
#include <vector>

#include "fuzzer_temp_file.h"
#include "matio.h"

// H2: drive Mat_VarRead73's struct/cell reference-dataset path, which calls
// Mat_H5ReadNextReferenceData -> Mat_VarRead73 -> H5Dread for field datasets.
//
// We keep the reference harness's byte-to-API mapping exactly: the whole
// (data, size) buffer is written to a temp file and opened with Mat_Open, then
// each top-level variable is read fully with Mat_VarReadDataAll. That read path
// recurses into Mat_VarRead73 for struct/cell fields, which is where the
// reference-dataset read (and the unchecked dims/nbytes vs. HDF5 layout
// assumption) lives.
//
// Divergence from the reference harness: we intentionally do NOT iterate struct
// fields / cells by hand and we do NOT free child matvars (the library owns
// those). We only free the top-level matvar we own. We also steer away from the
// unrelated Mat_VarFree teardown bug by freeing with the simplest ownership
// discipline and letting Mat_VarReadDataAll do the deep read that reaches the
// region of interest.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 8) {
    return 0;
  }

  FuzzerTemporaryFile temp_file(data, size);

  mat_t *matfd = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
  if (matfd == nullptr) {
    return 0;
  }

  // Same mapping as the reference harness: enumerate variables and read them
  // fully. The deep read of a MAT_C_STRUCT/MAT_C_CELL variable drives the
  // reference-dataset path (Mat_H5ReadNextReferenceData) and the compact/
  // contiguous HDF5 read that the root cause concerns.
  matvar_t *matvar = nullptr;
  while ((matvar = Mat_VarReadNextInfo(matfd)) != nullptr) {
    // This is the crucial call that recurses through Mat_VarRead73 into the
    // struct/cell field reference-read path for this variable.
    Mat_VarReadDataAll(matfd, matvar);

    // Only touch the top-level matvar we own. Child field/cell matvars are
    // owned by the library and are freed by Mat_VarFree on the parent, so we
    // never free them ourselves (avoids the unrelated teardown double-free).
    Mat_VarFree(matvar);
    matvar = nullptr;
  }

  Mat_Close(matfd);

  return 0;
}