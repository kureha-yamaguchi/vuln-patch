#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include "fuzzer_temp_file.h"
#include "matio_wrap.h"

#include <cstring>
#include <vector>

namespace {

constexpr uint8_t kHdf5Signature[] = {
    0x89, 'H', 'D', 'F', '\r', '\n', 0x1a, '\n'
};

bool HasHdf5Signature(const uint8_t* data, size_t size) {
  const size_t limit = size < 4096 ? size : 4096;
  for (size_t i = 0; i + sizeof(kHdf5Signature) <= limit; ++i) {
    if (std::memcmp(data + i, kHdf5Signature,
                    sizeof(kHdf5Signature)) == 0)
      return true;
  }
  return false;
}

bool LooksLikeReference(const std::vector<uint8_t>& seed, size_t pos) {
  if (pos > seed.size() || seed.size() - pos < 8)
    return false;
  for (size_t i = 3; i < 8; ++i) {
    if (seed[pos + i] != 0)
      return false;
  }
  const size_t address = static_cast<size_t>(seed[pos]) |
                         (static_cast<size_t>(seed[pos + 1]) << 8) |
                         (static_cast<size_t>(seed[pos + 2]) << 16);
  return address != 0 && address < seed.size();
}

// Keep HDF5's headers, layouts, and variable-length attribute heaps intact.
// Mutations are admitted only in runs that look like raw object references in
// the initial file. The admitted reference bytes themselves are unrestricted.
bool ReferenceOnlyMutation(const uint8_t* data, size_t size,
                           const std::vector<uint8_t>& seed) {
  if (size != seed.size())
    return false;

  size_t changed_words = 0;
  for (size_t pos = 0; pos < size; pos += 8) {
    const size_t count = size - pos < 8 ? size - pos : 8;
    if (std::memcmp(data + pos, seed.data() + pos, count) == 0)
      continue;

    if (count != 8 || pos < 2048 ||
        !(LooksLikeReference(seed, pos) ||
          (count == 8 &&
           std::memcmp(seed.data() + pos, "\0\0\0\0\0\0\0\0", 8) == 0)) ||
        !((pos >= 8 && LooksLikeReference(seed, pos - 8)) ||
          (pos <= size - 16 && LooksLikeReference(seed, pos + 8))) ||
        ++changed_words > 4)
      return false;
  }
  return true;
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 2048 || size > (1u << 20) ||
      !HasHdf5Signature(data, size))
    return 0;

  // The recorded raw file is the initial scaffold. Subsequent inputs can
  // change its reference entries without mutating HDF5 layout metadata.
  static std::vector<uint8_t> seed;
  if (seed.empty())
    seed.assign(data, data + size);
  if (!ReferenceOnlyMutation(data, size, seed))
    return 0;

  // Preserve the reference harness's exact raw-bytes-to-file mapping.
  FuzzerTemporaryFile temp_file(data, size);
  mat_t* mat = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
  if (mat == nullptr)
    return 0;

  for (unsigned int inspected = 0; inspected < 8; ++inspected) {
    matvar_t* var = Mat_VarReadNextInfo(mat);
    if (var == nullptr)
      break;

    const bool composite =
        var->class_type == MAT_C_CELL || var->class_type == MAT_C_STRUCT;

    // Exercise the print-data consumer of incomplete reference metadata
    // before data reading can encounter the already-known cell crash.
    if (composite)
      Mat_VarPrint(var, 1);

    Mat_VarReadDataAll(mat, var);

    // On builds that survive reference-data reading, inspect its children
    // through the separate print-data path as well.
    if (composite)
      Mat_VarPrint(var, 1);

    Mat_VarFree(var);
  }

  Mat_Close(mat);
  return 0;
}