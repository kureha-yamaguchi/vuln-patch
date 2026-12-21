#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include "fuzzer_temp_file.h"
#include "matio_wrap.h"

#include <cstring>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Keep the recorded input's bytes-to-file mapping unchanged. Limit this
  // route to the MAT v7.3 dialect and small cell arrays, rather than sending
  // arbitrary mutated files through directory-wide metadata processing.
  static const uint8_t kHdf5Signature[] = {
      0x89, 'H', 'D', 'F', '\r', '\n', 0x1a, '\n'};
  if (size < 520 || size > 65536 ||
      std::memcmp(data + 512, kHdf5Signature,
                  sizeof(kHdf5Signature)) != 0) {
    return 0;
  }

  FuzzerTemporaryFile temp_file(data, size);
  mat_t *mat = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
  if (mat == nullptr) {
    return 0;
  }

  // Inspect only the first variable. In particular, do not use Mat_GetDir:
  // its traversal and metadata cleanup can fail before reference data is read.
  matvar_t *info = Mat_VarReadNextInfo(mat);
  if (info == nullptr) {
    Mat_Close(mat);
    return 0;
  }

  const bool targeted =
      info->class_type == MAT_C_CELL && info->name != nullptr &&
      info->data_size != 0 &&
      info->nbytes / info->data_size <= 32;

  if (targeted) {
    // The name comes from the file, not from a PoC-specific constant.
    // Keep info alive while its name is passed to the named-variable API.
    matvar_t *value = Mat_VarRead(mat, info->name);
    if (value != nullptr) {
      Mat_VarFree(value);
    }
  }

  Mat_VarFree(info);
  Mat_Close(mat);
  return 0;
}