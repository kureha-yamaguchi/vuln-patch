#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include "fuzzer_temp_file.h"
#include "matio_wrap.h"

#include <cstring>
#include <string>

namespace {

bool HasHdf5Signature(const uint8_t* data, size_t size) {
  static const uint8_t signature[] = {
      0x89, 'H', 'D', 'F', 0x0d, 0x0a, 0x1a, 0x0a};

  if (size >= sizeof(signature) &&
      std::memcmp(data, signature, sizeof(signature)) == 0) {
    return true;
  }

  // HDF5 also permits a user block at a power-of-two offset.
  for (size_t offset = 512; offset <= size &&
                              size - offset >= sizeof(signature);) {
    if (std::memcmp(data + offset, signature, sizeof(signature)) == 0) {
      return true;
    }
    if (offset > size / 2) break;
    offset *= 2;
  }
  return false;
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (!HasHdf5Signature(data, size)) return 0;

  // Keep the recorded PoC's bytes-to-file mapping unchanged. Deletion gets a
  // separate writable copy so the subsequent read still sees the raw input.
  FuzzerTemporaryFile original(data, size);
  FuzzerTemporaryFile writable_copy(data, size);

  mat_t* mat = Mat_Open(writable_copy.filename(), MAT_ACC_RDWR);
  if (mat == nullptr) return 0;

  size_t count = 0;
  char** names = Mat_GetDir(mat, &count);
  bool safe_to_delete = names != nullptr && count > 0 && count <= 64;
  if (safe_to_delete) {
    for (size_t i = 0; i < count; ++i) {
      if (names[i] == nullptr || names[i][0] == '\0') {
        safe_to_delete = false;
        break;
      }
    }
  }

  // Mat_VarDelete compares the names returned by Mat_VarReadNext. Screen
  // metadata first so malformed, nameless variables do not send this target
  // into the unrelated strcmp failure.
  if (safe_to_delete) {
    Mat_Rewind(mat);
    size_t seen = 0;
    matvar_t* var = nullptr;
    while (seen <= count && (var = Mat_VarReadNextInfo(mat)) != nullptr) {
      if (var->name == nullptr || var->name[0] == '\0') {
        safe_to_delete = false;
      }
      Mat_VarFree(var);
      ++seen;
      if (!safe_to_delete) break;
    }
    if (seen != count) safe_to_delete = false;
  }

  if (safe_to_delete) {
    // Own the name independently: deletion may replace the MAT directory.
    const std::string name(names[0]);
    Mat_Rewind(mat);
    Mat_VarDelete(mat, name.c_str());
  }

  Mat_Close(mat);
  if (safe_to_delete) MatioRead(original.filename());
  return 0;
}