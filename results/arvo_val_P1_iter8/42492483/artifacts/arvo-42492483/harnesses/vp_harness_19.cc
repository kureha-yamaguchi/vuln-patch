#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <string>
#include <vector>
#include "fuzzer_temp_file.h"
#include "matio.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  // Keep the reference harness byte-to-API mapping EXACTLY: the whole
  // (data, size) becomes the MAT file passed to Mat_Open, no prefix consumed,
  // no re-encoding. The PoC is a MAT 7.3 (HDF5) file and remains valid here.
  FuzzerTemporaryFile temp_file(data, size);

  mat_t* matfd = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
  if (matfd == nullptr) {
    return 0;
  }

  // Enumerate the directory to obtain the variable names present in the file.
  // This is the public, legitimate way to discover names; the fuzzer owns the
  // HDF5 dataset metadata behind each name.
  size_t n = 0;
  char** dir = Mat_GetDir(matfd, &n);

  if (dir != nullptr && n > 0) {
    for (size_t i = 0; i < n; i++) {
      const char* name = dir[i];
      if (name == nullptr)
        continue;

      Mat_Rewind(matfd);

      // Read only the metadata/info for this variable first. This primes the
      // matvar with dims / class_type / data_type / hdf5 layout parsed from the
      // container, WITHOUT yet performing the bulk data copy.
      matvar_t* matvar = Mat_VarReadInfo(matfd, name);
      if (matvar == nullptr)
        continue;

      // NEW ROUTE: Mat_VarRead invokes the internal dispatcher ReadData, which
      // routes v7.3 variables into Mat_VarRead73. This is a different public
      // entry point than Mat_VarReadDataAll / Mat_VarReadNextInfo used by the
      // reference harness, and it exercises the ReadData -> Mat_VarRead73 path
      // where the dims-derived allocation (SafeMulDims/SafeMul) is trusted to
      // cover what H5Dread transfers. A dataset whose HDF5 layout describes more
      // bytes than the MATLAB dims imply overflows in H5VM_memcpyvv.
      Mat_VarFree(matvar);

      matvar_t* full = Mat_VarRead(matfd, name);
      if (full != nullptr) {
        // Touch the result through a benign query, then let the library own and
        // free its own storage. We do not probe teardown-sensitive paths.
        Mat_VarGetSize(full);
        Mat_VarFree(full);
      }
    }
  }

  Mat_Close(matfd);

  return 0;
}