#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <string>
#include <vector>

#include "fuzzer_temp_file.h"
#include "matio.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  FuzzerTemporaryFile temp_file(data, size);

  // --- Route 1: drive the parsed state through Mat_VarReadNext (the
  // sequential full-read entry point), which goes through ReadData ->
  // Mat_VarRead73, a path the reference harness (VarReadNextInfo +
  // VarReadDataAll) does not take. ---
  {
    mat_t* matfd = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
    if (matfd != nullptr) {
      matvar_t* matvar = nullptr;
      while ((matvar = Mat_VarReadNext(matfd)) != nullptr) {
        Mat_VarGetSize(matvar);
        Mat_VarFree(matvar);
      }
      Mat_Close(matfd);
    }
  }

  // --- Route 2: enumerate the directory, then read each variable BY NAME
  // using Mat_VarRead. Mat_VarRead -> ReadData -> Mat_VarRead73, another
  // uncovered route into the compact/contiguous HDF5 read region. This also
  // exercises the directory/name lookup path differently from the reference
  // harness's info-only enumeration. ---
  {
    mat_t* matfd = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
    if (matfd != nullptr) {
      size_t n = 0;
      char** dir = Mat_GetDir(matfd, &n);
      if (dir != nullptr) {
        for (size_t i = 0; i < n; i++) {
          if (dir[i] == nullptr)
            continue;
          Mat_Rewind(matfd);
          matvar_t* matvar = Mat_VarRead(matfd, dir[i]);
          if (matvar != nullptr) {
            Mat_VarGetSize(matvar);
            Mat_VarFree(matvar);
          }
        }
      }
      Mat_Close(matfd);
    }
  }

  // --- Route 3 (anchor): keep the reference harness's exact byte-to-API
  // mapping so the recorded PoC still triggers. Mat_VarReadNextInfo then
  // Mat_VarReadDataAll drives Mat_VarRead73 and reaches the memcpy. ---
  {
    mat_t* matfd = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
    if (matfd == nullptr) {
      return 0;
    }

    size_t n = 0;
    Mat_GetDir(matfd, &n);
    Mat_Rewind(matfd);

    matvar_t* matvar = nullptr;
    while ((matvar = Mat_VarReadNextInfo(matfd)) != nullptr) {
      Mat_VarReadDataAll(matfd, matvar);
      Mat_VarGetSize(matvar);
      Mat_VarFree(matvar);
    }

    Mat_Close(matfd);
  }

  return 0;
}