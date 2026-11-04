#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <string>
#include <vector>

#include "fuzzer_temp_file.h"
#include "matio.h"

// This harness drives the HDF5-backed MAT 7.3 reader (Mat_VarRead73) which is
// reached from the public API via Mat_VarReadDataAll / Mat_VarRead.
// The crash is a heap-buffer-overflow in H5Dread (memcpy inside HDF5) when a
// variable's declared dimensions/class produce an nbytes that does not match
// the dataset's actual on-disk size. We reach the same region through several
// public read entry points to open diverse routes into Mat_VarRead73.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  FuzzerTemporaryFile temp_file(data, size);

  // Select a read strategy from the first byte so mutations explore different
  // paths into the same region, while keeping the rest of the bytes as the
  // verbatim MAT file (so the recorded PoC remains a valid seed).
  uint8_t mode = 0;
  if (size > 0)
    mode = data[0] % 4;

  mat_t *matfd = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
  if (matfd == nullptr) {
    return 0;
  }

  size_t n = 0;
  Mat_GetDir(matfd, &n);
  Mat_Rewind(matfd);

  switch (mode) {
    case 0: {
      // Route 1: read info then read all data (reference-style but explicit).
      matvar_t *matvar = nullptr;
      while ((matvar = Mat_VarReadNextInfo(matfd)) != nullptr) {
        Mat_VarReadDataAll(matfd, matvar);
        Mat_VarGetSize(matvar);
        Mat_VarFree(matvar);
      }
      break;
    }
    case 1: {
      // Route 2: read info, then fetch each variable by name via Mat_VarRead,
      // which performs a fresh read of the full data (different entry path into
      // Mat_VarRead73).
      matvar_t *info = nullptr;
      while ((info = Mat_VarReadNextInfo(matfd)) != nullptr) {
        const char *name = info->name;
        if (name != nullptr) {
          matvar_t *full = Mat_VarRead(matfd, name);
          if (full != nullptr) {
            Mat_VarGetSize(full);
            Mat_VarFree(full);
          }
        }
        Mat_VarFree(info);
      }
      break;
    }
    case 2: {
      // Route 3: iterate directory names and read each variable directly.
      size_t ndir = 0;
      char **dir = Mat_GetDir(matfd, &ndir);
      if (dir != nullptr) {
        for (size_t i = 0; i < ndir; i++) {
          if (dir[i] == nullptr)
            continue;
          matvar_t *full = Mat_VarRead(matfd, dir[i]);
          if (full != nullptr) {
            Mat_VarGetSize(full);
            Mat_VarFree(full);
          }
        }
      }
      break;
    }
    case 3: {
      // Route 4: read next (info + data combined) in a loop.
      matvar_t *matvar = nullptr;
      while ((matvar = Mat_VarReadNext(matfd)) != nullptr) {
        Mat_VarGetSize(matvar);
        Mat_VarFree(matvar);
      }
      break;
    }
  }

  Mat_Close(matfd);
  return 0;
}