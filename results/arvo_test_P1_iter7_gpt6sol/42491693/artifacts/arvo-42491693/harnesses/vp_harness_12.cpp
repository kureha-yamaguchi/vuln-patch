#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include "fuzzer_temp_file.h"
#include "matio_wrap.h"

#include <cstring>
#include <vector>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Keep the HDF5 metadata from the initial MAT v7.3 seed unchanged. Mutating
  // that metadata can fail in group-link parsing before reference data is read.
  static std::vector<uint8_t> seed;
  constexpr char kHeaderText[] = "file, Platform: GLNXA64";
  constexpr size_t kControlBytes = 15;

  if (size < 520 || size > 131072 ||
      std::memcmp(data + kControlBytes, kHeaderText,
                  sizeof(kHeaderText) - 1) != 0) {
    return 0;
  }
  if (seed.empty()) {
    seed.assign(data, data + size);
  }
  if (size != seed.size() ||
      std::memcmp(data + kControlBytes, seed.data() + kControlBytes,
                  size - kControlBytes) != 0) {
    return 0;
  }

  // The main input retains the reference harness's exact bytes-to-file mapping.
  FuzzerTemporaryFile raw_file(data, size);

  // Use a stable container for the additional route. The first input bytes
  // control the parsed structure's dimensions below, rather than corrupting
  // HDF5 metadata on disk.
  std::vector<uint8_t> container(data, data + size);
  std::memcpy(container.data(), seed.data(), kControlBytes);
  FuzzerTemporaryFile variant_file(container.data(), container.size());

  mat_t *mat = Mat_Open(variant_file.filename(), MAT_ACC_RDONLY);
  if (mat != nullptr) {
    Mat_Rewind(mat);

    for (size_t pass = 0; pass < 16; ++pass) {
      matvar_t *var = Mat_VarReadNextInfo(mat);
      if (var == nullptr) break;

      matvar_t *target = nullptr;
      if (var->class_type == MAT_C_CELL && var->data != nullptr &&
          var->data_size == sizeof(matvar_t *) &&
          var->nbytes / var->data_size <= 256) {
        const size_t slots = var->nbytes / var->data_size;
        matvar_t **cells = static_cast<matvar_t **>(var->data);
        const size_t start = slots == 0 ? 0 : data[4] % slots;
        for (size_t i = 0; i < slots; ++i) {
          matvar_t *child = cells[(start + i) % slots];
          if (child != nullptr && child->class_type == MAT_C_STRUCT) {
            target = child;
            break;
          }
        }
      } else if (var->class_type == MAT_C_STRUCT) {
        target = var;
      }

      if (target != nullptr) {
        // Vary the dimensions consumed by Mat_VarRead73's structure-field
        // traversal, without claiming more field slots than the parsed
        // dimensions originally described.
        bool changed = false;
        size_t old0 = 0, old1 = 0;
        if (target->dims != nullptr && target->rank >= 2 &&
            target->rank <= 16) {
          size_t original = 1;
          bool bounded = true;
          for (int i = 0; i < target->rank; ++i) {
            if (target->dims[i] > 256 ||
                (target->dims[i] != 0 &&
                 original > 256 / target->dims[i])) {
              bounded = false;
              break;
            }
            original *= target->dims[i];
          }

          const size_t d0 =
              static_cast<size_t>(data[0]) |
              (static_cast<size_t>(data[1]) << 8);
          const size_t d1 =
              static_cast<size_t>(data[2]) |
              (static_cast<size_t>(data[3]) << 8);
          if (bounded && d0 != 0 && d1 != 0 && d0 <= original &&
              d1 <= original / d0) {
            old0 = target->dims[0];
            old1 = target->dims[1];
            target->dims[0] = d0;
            target->dims[1] = d1;
            changed = true;
          }
        }

        Mat_VarReadDataAll(mat, target);

        if (changed) {
          target->dims[0] = old0;
          target->dims[1] = old1;
        }
        Mat_VarFree(var);
        break;
      }

      if (var->class_type == MAT_C_CELL) {
        Mat_VarReadDataAll(mat, var);
        Mat_VarFree(var);
        break;
      }
      Mat_VarFree(var);
    }
    Mat_Close(mat);
  }

  return MatioRead(raw_file.filename());
}