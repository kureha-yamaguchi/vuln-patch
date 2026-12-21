#include <cstddef>
#include <cstdint>
#include <cstdlib>

#include "fuzzer_temp_file.h"
#include "matio_wrap.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Preserve the reference harness's byte-for-byte file mapping.
  FuzzerTemporaryFile temp_file(data, size);

  mat_t *mat = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
  if (mat == nullptr)
    return 0;

  size_t n = 0;
  Mat_GetDir(mat, &n);
  Mat_Rewind(mat);

  matvar_t *var = nullptr;
  while ((var = Mat_VarReadNextInfo(mat)) != nullptr) {
    // Exercise the parsed child metadata before the data-read path. Do not
    // issue an additional dataset read or traverse child pointers ourselves.
    Mat_VarGetSize(var);
    Mat_VarReadDataAll(mat, var);
    Mat_VarFree(var);
  }

  Mat_Close(mat);
  return 0;
}