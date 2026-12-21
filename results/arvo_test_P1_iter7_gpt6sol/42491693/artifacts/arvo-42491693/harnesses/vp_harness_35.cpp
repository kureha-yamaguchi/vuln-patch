#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include "fuzzer_temp_file.h"
#include "matio_wrap.h"

namespace {

// Avoid the named-lookup cleanup path for reference trees that already contain
// an absent or incomplete cell child. Bound inspection of malformed metadata.
bool CanUseNamedLookup(const matvar_t* var, unsigned depth) {
  if (var == nullptr || var->internal == nullptr || depth > 4)
    return false;

  if (var->class_type == MAT_C_STRUCT)
    return false;

  if (var->class_type != MAT_C_CELL)
    return true;

  if (var->data == nullptr ||
      var->data_size != sizeof(matvar_t*) ||
      var->nbytes == 0 ||
      var->nbytes % var->data_size != 0)
    return false;

  const size_t count = var->nbytes / var->data_size;
  if (count > 64)
    return false;

  auto* cells = static_cast<matvar_t* const*>(var->data);
  for (size_t i = 0; i < count; ++i) {
    if (!CanUseNamedLookup(cells[i], depth + 1))
      return false;
  }
  return true;
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  // MAT v7.3 files have an HDF5 signature following their user block.
  static const uint8_t kHdf5Signature[8] =
      {0x89, 'H', 'D', 'F', 0x0d, 0x0a, 0x1a, 0x0a};
  if (size < 520 || size > (1u << 20))
    return 0;
  for (size_t i = 0; i < sizeof(kHdf5Signature); ++i) {
    if (data[512 + i] != kHdf5Signature[i])
      return 0;
  }

  // Preserve the reference target's byte-for-byte file mapping.
  FuzzerTemporaryFile temp_file(data, size);
  mat_t* mat = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
  if (mat == nullptr)
    return 0;

  // Read metadata without Mat_GetDir's separate HDF5 metadata traversal.
  matvar_t* info = Mat_VarReadNextInfo(mat);
  if (info != nullptr) {
    // Exercise the named entry point only when its metadata-cleanup path does
    // not already contain an absent reference child.
    if (info->name != nullptr && CanUseNamedLookup(info, 0)) {
      matvar_t* named = Mat_VarRead(mat, info->name);
      if (named != nullptr)
        Mat_VarFree(named);
    }

    // For incomplete reference trees, enter the reference-data reader
    // directly rather than triggering Mat_VarReadInfo's cleanup crash.
    Mat_VarReadDataAll(mat, info);
    Mat_VarFree(info);
  }

  Mat_Close(mat);
  return 0;
}