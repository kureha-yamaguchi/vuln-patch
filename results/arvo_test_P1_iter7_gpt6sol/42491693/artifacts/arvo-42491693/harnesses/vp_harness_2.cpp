#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include "fuzzer_temp_file.h"
#include "matio_wrap.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 512)
    return 0;

  // Preserve the reference harness's byte-for-byte file mapping.
  FuzzerTemporaryFile temp_file(data, size);
  mat_t *mat = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
  if (mat == nullptr)
    return 0;

  // Avoid metadata cleanup in Mat_GetDir and exclude unrelated MAT formats.
  if (mat->version != MAT_FT_MAT73) {
    Mat_Close(mat);
    return 0;
  }

  // Get the name from parsed metadata, then exercise the named-variable
  // read path rather than MatioRead's read-next-data path.
  for (size_t i = 0; i < 8; ++i) {
    matvar_t *info = Mat_VarReadNextInfo(mat);
    if (info == nullptr)
      break;

    const bool candidate =
        info->name != nullptr &&
        (info->class_type == MAT_C_CELL || info->class_type == MAT_C_STRUCT);

    if (candidate) {
      matvar_t *value = Mat_VarRead(mat, info->name);
      if (value != nullptr)
        Mat_VarFree(value);
    }

    Mat_VarFree(info);
    if (candidate)
      break;
  }

  Mat_Close(mat);
  return 0;
}