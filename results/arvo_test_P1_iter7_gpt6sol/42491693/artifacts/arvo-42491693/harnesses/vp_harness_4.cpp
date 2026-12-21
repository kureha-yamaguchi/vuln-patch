#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include "fuzzer_temp_file.h"
#include "matio_wrap.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // MAT v7.3 files place the HDF5 signature after a 512-byte user block.
  static const uint8_t kHdf5Signature[] = {
      0x89, 'H', 'D', 'F', '\r', '\n', 0x1a, '\n'};
  if (size < 512 + sizeof(kHdf5Signature))
    return 0;
  for (size_t i = 0; i < sizeof(kHdf5Signature); ++i) {
    if (data[512 + i] != kHdf5Signature[i])
      return 0;
  }

  FuzzerTemporaryFile temp_file(data, size);
  mat_t *mat = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
  if (mat == nullptr)
    return 0;

  // Avoid Mat_GetDir's metadata scan and cleanup. Obtain the name from the
  // first cell variable's metadata, then exercise the named-read entry point.
  matvar_t *info = Mat_VarReadNextInfo(mat);
  if (info != nullptr) {
    if (info->class_type == MAT_C_CELL && info->name != nullptr) {
      matvar_t *value = Mat_VarRead(mat, info->name);
      if (value != nullptr)
        Mat_VarFree(value);
    }
    Mat_VarFree(info);
  }

  Mat_Close(mat);
  return 0;
}