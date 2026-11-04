#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <string>
#include <vector>

#include "fuzzer_temp_file.h"
#include "matio.h"

#include <cstdio>
#include <cstring>

// Only classes without nested field/cell matvars are duplicated, so the
// duplicate never shares or recursively copies child matvars.
static bool IsFlatClass(int class_type) {
  switch (class_type) {
    case MAT_C_DOUBLE:
    case MAT_C_SINGLE:
    case MAT_C_INT64:
    case MAT_C_UINT64:
    case MAT_C_INT32:
    case MAT_C_UINT32:
    case MAT_C_INT16:
    case MAT_C_UINT16:
    case MAT_C_INT8:
    case MAT_C_UINT8:
    case MAT_C_CHAR:
      return true;
    default:
      return false;
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  // Same byte-to-API mapping as the reference harness: whole input -> file.
  FuzzerTemporaryFile temp_file(data, size);

  mat_t* matfd = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
  if (matfd == nullptr) {
    return 0;
  }

  size_t n = 0;
  Mat_GetDir(matfd, &n);
  Mat_Rewind(matfd);

  matvar_t* matvar = nullptr;
  while ((matvar = Mat_VarReadNextInfo(matfd)) != nullptr) {
    matvar_t* dup = nullptr;

    // New route: deep-duplicate the parsed matvar (rank/dims/nbytes owned
    // by the file bytes) before the data read. Deep copy only, and only for
    // classes without nested matvars.
    if (IsFlatClass(matvar->class_type)) {
      dup = Mat_VarDuplicate(matvar, 1);
      if (dup != nullptr) {
        // Oracle: a duplicate must agree with its source on shape and size.
        if (dup->rank != matvar->rank) {
          fprintf(stderr, "[oracle:dup-rank] rank %d != %d\n", dup->rank,
                  matvar->rank);
          std::abort();
        }
        if (matvar->rank > 0 && matvar->dims != nullptr &&
            dup->dims != nullptr &&
            memcmp(dup->dims, matvar->dims,
                   (size_t)matvar->rank * sizeof(*matvar->dims)) != 0) {
          fprintf(stderr, "[oracle:dup-dims] dims differ after duplicate\n");
          std::abort();
        }
        if (dup->class_type != matvar->class_type ||
            dup->data_type != matvar->data_type ||
            dup->isComplex != matvar->isComplex) {
          fprintf(stderr, "[oracle:dup-type] type fields differ\n");
          std::abort();
        }
        if (Mat_VarGetSize(dup) != Mat_VarGetSize(matvar)) {
          fprintf(stderr, "[oracle:dup-size] GetSize differs\n");
          std::abort();
        }
      }
    }

    // Anchored read (same as reference harness).
    Mat_VarReadDataAll(matfd, matvar);
    Mat_VarGetSize(matvar);

    // Free the original first so any shared HDF5 id is closed once via the
    // owner; the duplicate's later close of the stale id is a harmless error.
    Mat_VarFree(matvar);
    if (dup != nullptr) {
      Mat_VarFree(dup);
    }
  }

  Mat_Close(matfd);

  return 0;
}