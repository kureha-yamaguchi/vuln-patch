#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

#include "fuzzer_temp_file.h"
#include "matio.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  FuzzerTemporaryFile temp_file(data, size);

  mat_t* matfd = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
  if (matfd == nullptr) {
    return 0;
  }

  // New route: enumerate the directory of variable names, then read each
  // named variable explicitly via Mat_VarReadInfo + Mat_VarRead(byname).
  // This drives the same parsed state into ReadData -> Mat_VarRead73 along a
  // by-name entry path the generic Mat_VarReadNextInfo loop does not take.
  size_t n = 0;
  char** dir = Mat_GetDir(matfd, &n);

  if (dir != nullptr && n > 0) {
    for (size_t i = 0; i < n; i++) {
      if (dir[i] == nullptr)
        continue;

      Mat_Rewind(matfd);

      // Read just the info (header) for this named variable first.
      matvar_t* info = Mat_VarReadInfo(matfd, dir[i]);
      if (info != nullptr) {
        // Metamorphic / consistency oracle: size computed before and after
        // materialising the data must agree for any correct implementation,
        // since element count and element size are fixed by the header.
        size_t size_before = Mat_VarGetSize(info);

        // Now materialise the data for the same variable through the
        // by-name full-read entry point (reaches ReadData -> Mat_VarRead73).
        Mat_Rewind(matfd);
        matvar_t* full = Mat_VarRead(matfd, dir[i]);
        if (full != nullptr) {
          size_t size_after = Mat_VarGetSize(full);

          // Only assert when both are the same variable shape and non-trivial.
          if (size_before != 0 && size_after != 0 &&
              info->rank == full->rank &&
              info->class_type == full->class_type) {
            int dims_match = 1;
            if (info->dims != nullptr && full->dims != nullptr) {
              for (int d = 0; d < info->rank; d++) {
                if (info->dims[d] != full->dims[d]) {
                  dims_match = 0;
                  break;
                }
              }
            }
            if (dims_match && size_before != size_after) {
              fprintf(stderr,
                      "[oracle:varsize-mismatch] Mat_VarGetSize disagrees "
                      "between info-only and full read for the same variable "
                      "(before=%zu after=%zu)\n",
                      size_before, size_after);
              std::abort();
            }
          }

          Mat_VarFree(full);
        }

        Mat_VarFree(info);
      }
    }
  }

  Mat_Close(matfd);

  return 0;
}