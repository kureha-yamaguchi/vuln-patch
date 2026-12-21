#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include "fuzzer_temp_file.h"
#include "matio_wrap.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size > 1024 * 1024)
    return 0;

  // Keep the recorded PoC's bytes-to-file mapping unchanged. In particular,
  // do not alter an HDF5 dataspace while retaining its original data buffer.
  FuzzerTemporaryFile temp_file(data, size);

  // Try the referenced-structure read path before the reference harness's
  // whole-file read. Metadata is obtained from the library, not fabricated
  // by changing its parsed dimensions or field count.
  mat_t *mat = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
  if (mat != nullptr) {
    size_t directory_size = 0;
    Mat_GetDir(mat, &directory_size);
    Mat_Rewind(mat);

    for (unsigned i = 0; i < 16; ++i) {
      matvar_t *var = Mat_VarReadNextInfo(mat);
      if (var == nullptr)
        break;

      bool read_data = false;
      if (var->class_type == MAT_C_STRUCT && var->internal != nullptr) {
        Mat_VarReadDataAll(mat, var);
        read_data = true;
      } else if (var->class_type == MAT_C_CELL && var->data != nullptr &&
                 var->nbytes >= sizeof(matvar_t *)) {
        // The first cell is enough to open the alternate public read path
        // without trusting a malformed cell's claimed element count.
        matvar_t *child = static_cast<matvar_t **>(var->data)[0];
        if (child != nullptr && child->class_type == MAT_C_STRUCT &&
            child->internal != nullptr &&
            (child->internal->hdf5_name != nullptr ||
             child->internal->id >= 0)) {
          Mat_VarReadDataAll(mat, child);
          read_data = true;
        }
      }

      Mat_VarFree(var);
      if (read_data)
        break;
    }
    Mat_Close(mat);
  }

  // Preserve the reference harness's anchored call on the same raw file.
  return MatioRead(temp_file.filename());
}