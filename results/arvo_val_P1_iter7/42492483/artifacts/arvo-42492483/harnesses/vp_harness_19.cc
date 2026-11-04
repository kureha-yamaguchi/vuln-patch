#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <string>
#include <vector>
#include "fuzzer_temp_file.h"
#include "matio.h"

#include <cstdio>
#include <cstring>

// Route: Mat_Open -> Mat_VarReadNextInfo -> Mat_VarDuplicate (info-only matvar,
// rank/dims taken straight from the parsed file) -> Mat_VarReadDataAll ->
// Mat_VarDuplicate (deep copy of the read matvar) -> Mat_VarGetSize.
// Mat_VarDuplicate copies in->rank*sizeof(size_t) from in->dims and walks
// num_fields / nbytes-derived data, trusting that they agree with what was
// actually allocated. That is the same "trust dims/rank/nbytes" assumption the
// MAT 7.3 reader makes.

static void CheckDupConsistency(const matvar_t *in, const matvar_t *out,
                                const char *stage) {
  if (in == nullptr || out == nullptr) return;
  if (in->rank != out->rank || in->class_type != out->class_type ||
      in->data_type != out->data_type || in->nbytes != out->nbytes ||
      in->isComplex != out->isComplex) {
    fprintf(stderr, "[oracle:dup-meta-%s] duplicated metadata differs\n",
            stage);
    std::abort();
  }
  if (in->dims != nullptr && out->dims != nullptr && in->rank > 0 &&
      in->rank < 64) {
    for (int i = 0; i < in->rank; ++i) {
      if (in->dims[i] != out->dims[i]) {
        fprintf(stderr, "[oracle:dup-dims-%s] dims[%d] %zu != %zu\n", stage, i,
                in->dims[i], out->dims[i]);
        std::abort();
      }
    }
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  FuzzerTemporaryFile temp_file(data, size);

  mat_t *matfd = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
  if (matfd == nullptr) {
    return 0;
  }

  matvar_t *matvar = nullptr;
  int count = 0;
  while ((matvar = Mat_VarReadNextInfo(matfd)) != nullptr) {
    if (++count > 64) {
      Mat_VarFree(matvar);
      break;
    }

    // 1) Duplicate the info-only matvar: rank/dims/num_fields come straight
    //    from the file metadata, data not yet loaded.
    matvar_t *dup_info = Mat_VarDuplicate(matvar, 1 /* copy all */);
    if (dup_info != nullptr) {
      CheckDupConsistency(matvar, dup_info, "info");
      Mat_VarGetSize(dup_info);
    }

    // 2) Read the actual data (anchor path into Mat_VarRead73 / H5Dread).
    Mat_VarReadDataAll(matfd, matvar);

    // 3) Deep-copy the populated matvar: copies nbytes worth of data / walks
    //    struct fields and cells according to dims and num_fields.
    matvar_t *dup_full = Mat_VarDuplicate(matvar, 1 /* copy all */);
    if (dup_full != nullptr) {
      CheckDupConsistency(matvar, dup_full, "full");
      Mat_VarGetSize(dup_full);
      // Duplicate of a duplicate (re-entrant use of the same site).
      matvar_t *dup2 = Mat_VarDuplicate(dup_full, 1);
      if (dup2 != nullptr) {
        CheckDupConsistency(dup_full, dup2, "dup2");
        Mat_VarFree(dup2);
      }
    }

    Mat_VarGetSize(matvar);

    if (dup_full != nullptr) Mat_VarFree(dup_full);
    if (dup_info != nullptr) Mat_VarFree(dup_info);
    Mat_VarFree(matvar);
  }

  Mat_Close(matfd);
  return 0;
}