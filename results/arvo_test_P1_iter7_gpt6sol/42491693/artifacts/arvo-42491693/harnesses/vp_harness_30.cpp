#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include "fuzzer_temp_file.h"
#include "matio_wrap.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Preserve the reference harness's byte-for-byte file mapping, including
  // for the recorded PoC.
  FuzzerTemporaryFile temp_file(data, size);
  mat_t *mat = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
  if (mat == nullptr)
    return 0;

  // Inspect metadata before choosing a data-reading route. Do not read
  // top-level numeric datasets: their HDF5 reads are outside this target's
  // reference-child assumption.
  matvar_t *first = Mat_VarReadNextInfo(mat);
  bool first_is_reference_container = false;
  if (first != nullptr) {
    first_is_reference_container =
        first->class_type == MAT_C_CELL || first->class_type == MAT_C_STRUCT;
    Mat_VarFree(first);
  }

  Mat_Rewind(mat);

  // Exercise the read-next entry point on the same file before the anchored
  // read-next-info / read-data-all path.
  if (first_is_reference_container) {
    matvar_t *via_next = Mat_VarReadNext(mat);
    if (via_next != nullptr)
      Mat_VarFree(via_next);
    Mat_Rewind(mat);
  }

  matvar_t *var = nullptr;
  while ((var = Mat_VarReadNextInfo(mat)) != nullptr) {
    if (var->class_type == MAT_C_CELL || var->class_type == MAT_C_STRUCT)
      Mat_VarReadDataAll(mat, var);
    Mat_VarFree(var);
  }

  Mat_Close(mat);
  return 0;
}