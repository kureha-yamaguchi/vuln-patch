#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <string>
#include <vector>

#include "fuzzer_temp_file.h"
#include "matio.h"

#include <cstdio>
#include <cstring>

// Check that a duplicate agrees with its source on the shape fields that
// Mat_VarDuplicate copies verbatim. Any correct duplicate must satisfy this.
static void CheckDuplicate(const matvar_t* in, const matvar_t* out,
                           const char* stage) {
  if (in == nullptr || out == nullptr) return;
  if (out->rank != in->rank) {
    fprintf(stderr, "[oracle:dup-rank] %s: rank %d != %d\n", stage,
            out->rank, in->rank);
    std::abort();
  }
  if (out->nbytes != in->nbytes) {
    fprintf(stderr, "[oracle:dup-nbytes] %s: nbytes %zu != %zu\n", stage,
            out->nbytes, in->nbytes);
    std::abort();
  }
  if (out->class_type != in->class_type || out->data_type != in->data_type) {
    fprintf(stderr, "[oracle:dup-type] %s: class/data type mismatch\n", stage);
    std::abort();
  }
  if (in->rank > 0 && in->dims != nullptr && out->dims != nullptr) {
    if (memcmp(in->dims, out->dims, (size_t)in->rank * sizeof(size_t)) != 0) {
      fprintf(stderr, "[oracle:dup-dims] %s: dims differ\n", stage);
      std::abort();
    }
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  // Same bytes-to-API mapping as the reference harness: whole input -> file.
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
    // New route: duplicate the info-only matvar (rank/dims straight from
    // the parsed file) before any data read happens.
    matvar_t* dup_info = Mat_VarDuplicate(matvar, 1 /* MAT_COPY_ALL-ish */);
    if (dup_info != nullptr) {
      CheckDuplicate(matvar, dup_info, "info");
      Mat_VarGetSize(dup_info);
      Mat_VarFree(dup_info);
    }

    Mat_VarReadDataAll(matfd, matvar);
    Mat_VarGetSize(matvar);

    // Duplicate again now that data (and nbytes) may be populated; this
    // drives the dims/nbytes/fields trust in Mat_VarDuplicate's deep copy.
    matvar_t* dup_data = Mat_VarDuplicate(matvar, 1);
    if (dup_data != nullptr) {
      CheckDuplicate(matvar, dup_data, "data");
      Mat_VarGetSize(dup_data);
      // Shallow-ish duplicate of the duplicate exercises a second level.
      matvar_t* dup2 = Mat_VarDuplicate(dup_data, 0);
      if (dup2 != nullptr) {
        CheckDuplicate(dup_data, dup2, "shallow");
        // Shallow copies may share data pointers; detach before freeing.
        dup2->data = nullptr;
        Mat_VarFree(dup2);
      }
      Mat_VarFree(dup_data);
    }

    Mat_VarFree(matvar);
  }

  Mat_Close(matfd);

  return 0;
}