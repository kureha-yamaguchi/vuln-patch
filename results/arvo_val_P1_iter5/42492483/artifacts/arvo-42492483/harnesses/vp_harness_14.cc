#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <string>
#include <vector>

#include "fuzzer_temp_file.h"
#include "matio.h"

// H2: Mat_VarRead73 numeric branch — reach H5Dread->memcpy via the numeric
// (MAT_C_DOUBLE..MAT_C_UINT8) class path in Mat_VarRead73, driving the same
// PoC bytes through Mat_Open then an explicit Mat_VarRead (name-based open)
// path that the reference harness does not use.
//
// The reference harness feeds (data,size) straight to Mat_Open via a temp file
// and iterates with Mat_VarReadNextInfo / Mat_VarReadDataAll. We KEEP that exact
// byte-to-API mapping for the anchor (so the recorded PoC still reaches the
// crash site), but first drive the same parsed state through the directory /
// Mat_VarRead(name) entry point — a distinct route into Mat_VarRead73's numeric
// branch for referenced/named datasets.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  // Same byte-to-API mapping as the reference harness: raw bytes -> temp file.
  FuzzerTemporaryFile temp_file(data, size);

  mat_t* matfd = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
  if (matfd == nullptr) {
    return 0;
  }

  // NEW ROUTE: enumerate the directory and read each variable by NAME.
  // Mat_VarRead(name) walks a different info-open path than
  // Mat_VarReadNextInfo, and for v7.3/HDF5 files it establishes
  // matvar->internal->hdf5_name and drives Mat_VarRead73's numeric branch
  // through H5Dopen(fid, hdf5_name, ...) -> H5Dread -> memcpy.
  size_t ndir = 0;
  char** dir = Mat_GetDir(matfd, &ndir);
  if (dir != nullptr) {
    for (size_t i = 0; i < ndir; i++) {
      if (dir[i] == nullptr)
        continue;
      // Name-based read: distinct entry into Mat_VarRead73 (numeric branch
      // via hdf5_name) not exercised by the reference harness's Next* loop.
      matvar_t* mv = Mat_VarRead(matfd, dir[i]);
      if (mv != nullptr) {
        Mat_VarGetSize(mv);
        Mat_VarFree(mv);
      }
    }
  }

  // ANCHOR: reproduce the reference harness's exact drive so the recorded PoC
  // still reaches the known numeric-read overflow on the vulnerable build.
  Mat_Rewind(matfd);

  matvar_t* matvar = nullptr;
  while ((matvar = Mat_VarReadNextInfo(matfd)) != nullptr) {
    Mat_VarReadDataAll(matfd, matvar);
    Mat_VarGetSize(matvar);
    Mat_VarFree(matvar);
  }

  Mat_Close(matfd);

  return 0;
}