#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <string>
#include <vector>

#include "fuzzer_temp_file.h"
#include "matio.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  // Keep the reference harness's byte-to-API mapping EXACTLY: the whole
  // (data,size) buffer becomes a temp file that Mat_Open parses. This is what
  // keeps the recorded PoC a valid seed.
  FuzzerTemporaryFile temp_file(data, size);

  // --- NEW ROUTE 1: drive the same bytes through Mat_VarReadNext (the full
  // read-everything entry point) instead of the Info+DataAll split that the
  // reference harness uses. This routes v7.3 variables into ReadData ->
  // Mat_VarRead73 along a different call order, then frees each one, exercising
  // Mat_VarFree's struct/cell field-count loop (H7) on fully-populated data. ---
  {
    mat_t* matfd = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
    if (matfd != nullptr) {
      Mat_Rewind(matfd);
      matvar_t* matvar = nullptr;
      int guard = 0;
      while (guard++ < 4096 &&
             (matvar = Mat_VarReadNext(matfd)) != nullptr) {
        // Oracle: SafeMulDims-derived nelems should never claim more elements
        // than a non-degenerate dims array can hold. If rank is set but dims is
        // null, or a dims entry is absurd relative to rank, the field-count loop
        // in Mat_VarFree will walk off the fields array. We only flag the
        // self-contradictory case the library itself trusts.
        if (matvar->rank > 0 && matvar->dims == nullptr) {
          fprintf(stderr,
                  "[oracle:dims-null-with-rank] rank=%d but dims==NULL; "
                  "Mat_VarFree would deref fields[] with bogus count\n",
                  matvar->rank);
          std::abort();
        }

        // NEW ROUTE 2: duplicate the parsed variable, exercising Mat_VarDuplicate
        // (which trusts rank/dims), then free BOTH. This runs real work on the
        // same bytes before the anchored free that reproduces the known site.
        matvar_t* dup = Mat_VarDuplicate(matvar, 1);
        if (dup != nullptr) {
          Mat_VarFree(dup);
        }

        // ANCHOR: free the fully-read struct/cell variable. For MAT_C_STRUCT /
        // MAT_C_CELL this is the H7 site: the free loop count comes from
        // SafeMulDims(dims) * num_fields, unchecked against the allocated
        // fields array.
        Mat_VarFree(matvar);
      }
      Mat_Close(matfd);
    }
  }

  // --- NEW ROUTE 3: re-open and drive the reference mapping (Info + DataAll)
  // so the recorded PoC still reaches Mat_VarRead73 / H5Dread exactly as it did
  // in the reference harness, keeping this harness a valid seed carrier while
  // also freeing via the struct/cell path (H7). ---
  {
    mat_t* matfd = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
    if (matfd == nullptr) {
      return 0;
    }

    size_t n = 0;
    Mat_GetDir(matfd, &n);
    Mat_Rewind(matfd);

    matvar_t* matvar = nullptr;
    int guard = 0;
    while (guard++ < 4096 &&
           (matvar = Mat_VarReadNextInfo(matfd)) != nullptr) {
      Mat_VarReadDataAll(matfd, matvar);
      Mat_VarGetSize(matvar);
      Mat_VarFree(matvar);
    }

    Mat_Close(matfd);
  }

  return 0;
}