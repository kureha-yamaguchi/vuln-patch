#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <string>
#include <vector>

#include "fuzzer_temp_file.h"
#include "matio.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  // Feed the PoC bytes to Mat_Open EXACTLY as the reference harness does:
  // write them unchanged into a temp file and open it read-only.
  FuzzerTemporaryFile temp_file(data, size);

  mat_t* matfd = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
  if (matfd == nullptr) {
    return 0;
  }

  // NEW ROUTE: enumerate the directory and drive each variable through
  // Mat_VarReadInfo + Mat_VarRead(name), which dispatches via the internal
  // ReadData() -> Mat_VarRead73() path -- a different entry point than the
  // reference harness's Mat_VarReadNextInfo / Mat_VarReadDataAll.
  size_t n = 0;
  char** dir = Mat_GetDir(matfd, &n);

  if (dir != nullptr && n > 0) {
    // Carve a selector from the fuzz input so libFuzzer's mutations steer
    // which variable (and in which order) we hit, giving the full range to
    // the attacker-controlled dims/layout metadata inside each dataset.
    size_t sel = 0;
    if (size >= 4) {
      sel = ((size_t)data[0] | ((size_t)data[1] << 8) |
             ((size_t)data[2] << 16) | ((size_t)data[3] << 24));
    }

    for (size_t k = 0; k < n; ++k) {
      size_t idx = (sel + k) % n;
      const char* name = dir[idx];
      if (name == nullptr)
        continue;

      // Route A: read info only first (populates matvar->internal metadata),
      // then force the data read through ReadData via Mat_VarRead.
      matvar_t* info = Mat_VarReadInfo(matfd, name);
      if (info != nullptr) {
        Mat_VarGetSize(info);
        Mat_VarFree(info);
      }

      // Primary new route into the region: Mat_VarRead -> ReadData ->
      // Mat_VarRead73 -> H5Dread -> ... -> H5VM_memcpyvv -> memcpy.
      // The HDF5 layout/dims mismatch is entirely fuzzer-owned; do NOT clamp.
      matvar_t* matvar = Mat_VarRead(matfd, name);
      if (matvar != nullptr) {
        Mat_VarGetSize(matvar);
        Mat_VarFree(matvar);
      }
    }
  }

  Mat_Close(matfd);

  return 0;
}