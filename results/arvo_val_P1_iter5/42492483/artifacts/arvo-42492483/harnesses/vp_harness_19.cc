#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <string>
#include <vector>

#include "fuzzer_temp_file.h"
#include "matio.h"

// H4: ReadData (mat73.c, caller of Mat_VarRead73).
//
// Route-in: Mat_Open then Mat_VarReadInfo / Mat_VarReadNext which route
// through ReadData -> Mat_VarRead73 for the v7.3 handler. This differs from
// the reference harness (which uses Mat_VarReadNextInfo + Mat_VarReadDataAll)
// by driving the data read through Mat_VarReadInfo + Mat_VarReadData and
// Mat_VarReadNext, the index-open / named-variable read paths. The same
// dims-vs-layout mismatch that overflows memcpy is reached through these
// distinct public entry points, testing whether a fix validated the layout
// extent before the read at the ReadData boundary.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Keep the reference harness's exact byte-to-API mapping for the PoC:
  // the whole (data, size) becomes the MAT file, no prefix consumed.
  FuzzerTemporaryFile temp_file(data, size);

  mat_t *matfd = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
  if (matfd == nullptr) {
    return 0;
  }

  // Build the directory so named-variable reads have something to resolve.
  size_t n = 0;
  char **dir = Mat_GetDir(matfd, &n);

  // Route 1: drive each variable through the named-read path
  // (Mat_VarReadInfo -> ReadData -> Mat_VarRead73). This is NOT the
  // ReadNextInfo/ReadDataAll path the reference harness uses.
  if (dir != nullptr) {
    for (size_t i = 0; i < n; i++) {
      if (dir[i] == nullptr)
        continue;

      // Mat_VarReadInfo establishes dims/class/nbytes from HDF5 metadata.
      matvar_t *info = Mat_VarReadInfo(matfd, dir[i]);
      if (info != nullptr) {
        // Mat_VarReadData routes through ReadData for the v7.3 handler,
        // performing the actual H5Dread into the (dims*class-size) buffer.
        Mat_VarReadData(matfd, info, info->data, info->start,
                        info->stride, info->edge);
        Mat_VarFree(info);
      }

      // Full named read as a second route into the same region.
      matvar_t *full = Mat_VarRead(matfd, dir[i]);
      if (full != nullptr) {
        Mat_VarGetSize(full);
        Mat_VarFree(full);
      }
    }
  }

  // Route 2: sequential read via Mat_VarReadNext (also routes through
  // ReadData), a different iteration entry than ReadNextInfo.
  Mat_Rewind(matfd);
  matvar_t *matvar = nullptr;
  while ((matvar = Mat_VarReadNext(matfd)) != nullptr) {
    Mat_VarGetSize(matvar);
    Mat_VarFree(matvar);
  }

  Mat_Close(matfd);

  return 0;
}