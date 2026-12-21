#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include "fuzzer_temp_file.h"
#include "matio_wrap.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Preserve the reference harness's byte-to-file mapping, including the
  // recorded PoC's header and HDF5 contents.
  FuzzerTemporaryFile temp_file(data, size);

  mat_t *mat = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
  if (mat == nullptr)
    return 0;

  size_t count = 0;
  Mat_GetDir(mat, &count);
  Mat_Rewind(mat);

  // Exercise the read-next entry point before the reference harness's
  // info-then-data path. Do not rewind and parse this variable a second time.
  matvar_t *var = Mat_VarReadNext(mat);
  if (var != nullptr) {
    Mat_VarFree(var);

    while ((var = Mat_VarReadNextInfo(mat)) != nullptr) {
      // The unchecked-child hypothesis concerns cells and structures.
      // Avoid reading unrelated top-level numeric datasets.
      if (var->class_type == MAT_C_CELL ||
          var->class_type == MAT_C_STRUCT) {
        Mat_VarReadDataAll(mat, var);
      }
      Mat_VarFree(var);
    }
  }

  Mat_Close(mat);
  return 0;
}