#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <string>
#include <vector>

#include "fuzzer_temp_file.h"
#include "matio.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  // Keep the reference harness's byte-to-API mapping EXACTLY: the PoC bytes
  // are written verbatim to a temp file and handed to Mat_Open.
  FuzzerTemporaryFile temp_file(data, size);

  mat_t* matfd = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
  if (matfd == nullptr) {
    return 0;
  }

  // Enumerate the variable directory (names owned by the mat handle).
  size_t n = 0;
  char** dir = Mat_GetDir(matfd, &n);

  if (dir != nullptr && n > 0) {
    // NEW ROUTE: instead of Mat_VarReadNextInfo + Mat_VarReadDataAll, drive the
    // same PoC bytes through the by-name public path:
    //   Mat_VarReadInfo(mat,name) -> parses metadata (dims/class/layout)
    //   Mat_VarRead(mat,name)     -> ReadData() -> Mat_VarRead73() -> H5Dread
    //                                -> H5VM_memcpyvv (the crash region).
    // ReadData is the internal route-in for H3 and is not exercised by the
    // accepted set (which only calls Mat_VarReadNextInfo/Mat_VarReadDataAll).
    for (size_t i = 0; i < n; i++) {
      const char* name = dir[i];
      if (name == nullptr) {
        continue;
      }

      // Mat_VarReadInfo populates matvar->dims / class_type / data_type and the
      // internal HDF5 names — the values SafeMulDims uses to size the
      // allocation that H5Dread then overfills. We deliberately do NOT clamp
      // or validate them.
      matvar_t* info = Mat_VarReadInfo(matfd, name);
      if (info == nullptr) {
        continue;
      }
      // info is a standalone copy owned by us; free it after we are done
      // probing so we do not disturb the mat handle's internal list.

      // Mat_VarRead reads a fresh copy by name: ReadData -> Mat_VarRead73,
      // issuing the HDF5 read into a dims-sized buffer. This is the anchored
      // call that reaches the memcpy region along the ReadData entry path.
      matvar_t* full = Mat_VarRead(matfd, name);

      // 'full' is a freshly allocated, fully-initialised standalone variable
      // (not owned by the mat handle), so freeing it here is safe and does not
      // hit the half-initialised teardown path that produced the unrelated
      // Mat_VarFree wild-free crash. Guard against the half-initialised info
      // the same way by only freeing what Mat_VarRead returned complete.
      if (full != nullptr) {
        Mat_VarFree(full);
      }
      Mat_VarFree(info);
    }
  }

  Mat_Close(matfd);
  return 0;
}