#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <string>
#include <vector>
#include "fuzzer_temp_file.h"
#include "matio.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  // Feed the PoC bytes to the API exactly as the reference harness does:
  // write them unchanged to a temp file and Mat_Open it.
  FuzzerTemporaryFile temp_file(data, size);

  mat_t* matfd = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
  if (matfd == nullptr) {
    return 0;
  }

  // Enumerate the directory to obtain legitimate variable names, the same
  // way the reference harness obtains its matvars (via the directory).
  size_t n = 0;
  char** dir = Mat_GetDir(matfd, &n);

  // NEW ROUTE: instead of Mat_VarReadNextInfo + Mat_VarReadDataAll, drive the
  // same parsed state through Mat_VarReadInfo(name) + Mat_VarRead(name).
  // Mat_VarRead invokes the internal static ReadData() dispatcher, which routes
  // v7.3 variables into Mat_VarRead73 -- the H3 route-in. This exercises the
  // same unchecked dims-vs-HDF5-size assumption through a different public
  // entry point than Mat_VarReadNext, reaching H5Dread / H5VM_memcpyvv.
  if (dir != nullptr && n > 0) {
    for (size_t i = 0; i < n; i++) {
      const char* name = dir[i];
      if (name == nullptr)
        continue;

      // Mat_VarReadInfo parses metadata (dims/class/data_type) without reading
      // the bulk data -- this is the same info step the reference harness does,
      // just name-addressed. It does NOT trigger the teardown wild-free path.
      matvar_t* info = Mat_VarReadInfo(matfd, name);
      if (info != nullptr) {
        Mat_VarFree(info);
      }

      // Mat_VarRead performs the full read: Mat_VarReadInfo -> ReadData ->
      // Mat_VarRead73 -> H5Dread. The library owns and fully initialises the
      // returned matvar, so freeing it here is safe (no half-init teardown).
      matvar_t* full = Mat_VarRead(matfd, name);
      if (full != nullptr) {
        Mat_VarFree(full);
      }
    }
  }

  Mat_Close(matfd);

  return 0;
}