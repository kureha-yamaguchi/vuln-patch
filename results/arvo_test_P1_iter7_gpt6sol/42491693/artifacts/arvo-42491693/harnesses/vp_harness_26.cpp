#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include "fuzzer_temp_file.h"
#include "matio_wrap.h"

#include <cstdio>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Preserve the reference harness's mapping for the recorded PoC.
  FuzzerTemporaryFile original(data, size);

  mat_t *mat = Mat_Open(original.filename(), MAT_ACC_RDONLY);
  if (mat == nullptr)
    return 0;

  size_t count = 0;
  Mat_GetDir(mat, &count);
  Mat_Rewind(mat);

  // A MAT v7.3 file has a 512-byte user block before its HDF5 container.
  // Build a canonical v7.3 header, then splice in the fuzz-controlled HDF5
  // container, including its dimensions, references, and field metadata.
  if (size >= 512) {
    FuzzerTemporaryFile variant(data, size);
    mat_t *created = Mat_CreateVer(variant.filename(), nullptr, MAT_FT_MAT73);
    if (created != nullptr) {
      Mat_Close(created);

      FILE *out = std::fopen(variant.filename(), "r+b");
      bool spliced = false;
      if (out != nullptr) {
        if (std::fseek(out, 512L, SEEK_SET) == 0 &&
            std::fwrite(data + 512, 1, size - 512, out) == size - 512)
          spliced = true;
        if (std::fclose(out) != 0)
          spliced = false;
      }

      if (spliced) {
        mat_t *group_path = Mat_Open(variant.filename(), MAT_ACC_RDONLY);
        if (group_path != nullptr) {
          size_t variant_count = 0;
          Mat_GetDir(group_path, &variant_count);
          Mat_Rewind(group_path);

          // Read metadata first so cell references to structure groups are
          // consumed through Mat_VarReadDataAll.
          for (unsigned i = 0; i < 4; ++i) {
            matvar_t *var = Mat_VarReadNextInfo(group_path);
            if (var == nullptr)
              break;
            Mat_VarReadDataAll(group_path, var);
            Mat_VarFree(var);
          }
          Mat_Close(group_path);
        }
      }
    }
  }

  // Keep the original, unmodified PoC as an anchor after exercising the
  // generated container.
  matvar_t *var;
  while ((var = Mat_VarReadNextInfo(mat)) != nullptr) {
    Mat_VarReadDataAll(mat, var);
    Mat_VarGetSize(var);
    Mat_VarFree(var);
  }

  Mat_Close(mat);
  return 0;
}