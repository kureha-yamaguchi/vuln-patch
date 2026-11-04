#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <string>
#include <vector>

#include "fuzzer_temp_file.h"
#include "matio.h"

// H2: Mat_H5ReadNextReferenceData
//
// Route: Mat_Open the MAT 7.3 (HDF5) buffer, then read a variable's data in a
// way that drives Mat_VarRead73's struct/cell branch, which in turn calls
// Mat_H5ReadNextReferenceData for field/cell entries whose hdf5_ref > 0.
//
// The root cause under test: Mat_VarRead73 (and the reference-read helper it
// calls) trusts matvar->dims/nbytes computed from the variable metadata to
// match the actual HDF5 dataset storage layout, mallocs matvar->nbytes and
// hands the buffer to H5Dread with H5S_ALL, overflowing when the on-disk
// compact/contiguous layout size exceeds the allocation.
//
// We keep the reference harness's byte-to-API mapping EXACTLY for the anchor
// PoC: the whole (data,size) buffer is written to a temp file and opened with
// Mat_Open, then every top-level variable's data is read via
// Mat_VarReadDataAll (which calls ReadData -> Mat_VarRead73). The crashing read
// path is driven the same way the reference harness drives it.
//
// To steer AWAY from the unrelated wild-free bug inside Mat_VarFree during
// teardown of half-built variables, we deliberately do NOT free the matvars we
// read here (the library still owns and closes them at Mat_Close for the file
// container; leaking per-input is acceptable for a fuzz harness and avoids the
// separate cleanup defect). We also do not recurse into child field/cell
// pointers for freeing.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 16)
    return 0;

  FuzzerTemporaryFile temp_file(data, size);

  mat_t *matfd = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
  if (matfd == nullptr)
    return 0;

  // Carve a small control byte from the tail to vary exploration mode without
  // disturbing the PoC's leading header bytes (which select the MAT 7.3
  // dialect). The PoC and its mutations still flow unchanged into Mat_Open.
  const uint8_t mode = data[size - 1];

  // Walk every top-level variable and force a full data read. This drives
  // ReadData -> Mat_VarRead73; for MAT_C_STRUCT / MAT_C_CELL variables whose
  // fields carry hdf5_ref > 0, Mat_VarRead73 dispatches into
  // Mat_H5ReadNextReferenceData (the assigned sibling site), which recomputes
  // sizes from field metadata and feeds H5Dread the same way.
  matvar_t *matvar = nullptr;
  int count = 0;
  while ((matvar = Mat_VarReadNextInfo(matfd)) != nullptr) {
    // This is the call that reaches the over-read region.
    Mat_VarReadDataAll(matfd, matvar);

    // Exploration: for container classes, also re-read individual
    // fields/cells by name/index so the reference-data helper is exercised on
    // sub-variables too. These accessors return borrowed pointers owned by the
    // parent matvar; we never free them.
    if (matvar->class_type == MAT_C_STRUCT) {
      // Iterate declared fields via the public field-name API.
      char * const *names = Mat_VarGetStructFieldnames(matvar);
      if (names != nullptr && matvar->internal != nullptr) {
        unsigned nf = Mat_VarGetNumberOfFields(matvar);
        for (unsigned f = 0; f < nf && f < 64; f++) {
          if (names[f] == nullptr)
            continue;
          // Index selects the linear element; mutate via control byte.
          matvar_t *field = Mat_VarGetStructFieldByName(
              matvar, names[f], (size_t)(mode % 8));
          if (field != nullptr) {
            // Drive the data read on the field, exercising the reference
            // path recursively. Do NOT free: parent owns it.
            Mat_VarReadDataAll(matfd, field);
          }
        }
      }
    } else if (matvar->class_type == MAT_C_CELL) {
      // Access cell elements by linear index.
      for (int ci = 0; ci < 8; ci++) {
        matvar_t *cell = Mat_VarGetCell(matvar, ci);
        if (cell == nullptr)
          break;
        Mat_VarReadDataAll(matfd, cell);
      }
    }

    // Intentionally NOT freeing `matvar` here: freeing half-built MAT 7.3
    // variables triggers an unrelated wild-free defect inside Mat_VarFree
    // during teardown, which is out of scope for this sibling. The file
    // container is closed below; per-input leakage is acceptable for fuzzing.

    if (++count > 64)
      break;
  }

  Mat_Close(matfd);
  return 0;
}