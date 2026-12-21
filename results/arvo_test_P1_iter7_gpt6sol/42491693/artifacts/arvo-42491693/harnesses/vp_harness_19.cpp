#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include "fuzzer_temp_file.h"
#include "matio_wrap.h"

#include <cstdio>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Preserve the reference harness's raw, unsplit byte-to-file mapping.
  FuzzerTemporaryFile temp_file(data, size);

  static const bool quiet = [] {
    return std::freopen("/dev/null", "w", stdout) != nullptr;
  }();
  (void)quiet;

  mat_t *mat = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
  if (mat != nullptr) {
    matvar_t *var = nullptr;
    while ((var = Mat_VarReadNextInfo(mat)) != nullptr) {
      const bool printable =
          var->rank > 0 && var->dims != nullptr &&
          static_cast<unsigned int>(var->class_type) <= 17U &&
          static_cast<unsigned int>(var->data_type) <= 24U;

      // Exercise the print consumer before the read that triggers the
      // recorded cell-reference fault.
      if (printable &&
          (var->class_type == MAT_C_STRUCT ||
           var->class_type == MAT_C_CELL)) {
        Mat_VarPrint(var, var->class_type == MAT_C_STRUCT ? 1 : 0);
      }

      Mat_VarReadDataAll(mat, var);

      // On inputs whose children survive data reading, inspect the populated
      // reference array through the distinct print-data path.
      if (printable &&
          (var->class_type == MAT_C_STRUCT ||
           var->class_type == MAT_C_CELL)) {
        Mat_VarPrint(var, 1);
      }

      Mat_VarFree(var);
    }
    Mat_Close(mat);
  }

  // Keep the original target's anchor, with exactly the same file contents.
  return MatioRead(temp_file.filename());
}