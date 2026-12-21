#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include "fuzzer_temp_file.h"
#include "matio_wrap.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Preserve the reference harness's byte-to-file mapping. In particular,
  // do not split the input or alter HDF5 dataspaces during metadata reading.
  FuzzerTemporaryFile temp_file(data, size);

  // Read a variable's metadata and data through the public API before the
  // reference harness's read path. For a cell containing a referenced
  // structure, Mat_VarReadDataAll also reads the referenced children.
  mat_t *mat = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
  if (mat != nullptr) {
    matvar_t *var = Mat_VarReadNextInfo(mat);
    if (var != nullptr) {
      Mat_VarReadDataAll(mat, var);
      Mat_VarFree(var);
    }
    Mat_Close(mat);
  }

  // Retain the original PoC route with exactly the original file bytes.
  return MatioRead(temp_file.filename());
}