#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <string>
#include <vector>

#include "fuzzer_temp_file.h"
#include "matio.h"

// H6: drive the struct/cell read + teardown path (Mat_VarFree) with the same
// byte-to-API mapping as the reference harness so the recorded PoC still
// anchors, while exercising struct/cell field enumeration (a route not used
// by the accepted harnesses) before the crash site is reached.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  // Keep the reference harness's byte-to-API mapping EXACTLY: the raw
  // (data, size) becomes the whole MAT file via a temporary file.
  FuzzerTemporaryFile temp_file(data, size);

  mat_t* matfd = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
  if (matfd == nullptr) {
    return 0;
  }

  size_t n = 0;
  Mat_GetDir(matfd, &n);
  Mat_Rewind(matfd);

  // Walk every top-level variable.  For each, read all data (this is the
  // anchored call that drives Mat_VarRead73 -> H5Dread -> the compact/contig
  // read overflow for the PoC), then exercise the struct/cell enumeration
  // route that no accepted harness takes before handing the matvar back to
  // the library-owned teardown.
  matvar_t* matvar = nullptr;
  while ((matvar = Mat_VarReadNextInfo(matfd)) != nullptr) {
    // Anchor: same deep read the reference harness performs.
    Mat_VarReadDataAll(matfd, matvar);

    // New route: enumerate struct fields / cell contents, which forces the
    // library to interpret num_fields / dims against the actual field/cell
    // pointer array (the SafeMulDims / num_fields trust that H6 targets).
    if (matvar->class_type == MAT_C_STRUCT) {
      int nfields = Mat_VarGetNumberOfFields(matvar);
      char* const* names = Mat_VarGetStructFieldnames(matvar);
      (void)names;
      for (int fi = 0; fi < nfields; fi++) {
        matvar_t* field =
            Mat_VarGetStructFieldByIndex(matvar, (size_t)fi, 0);
        if (field != nullptr) {
          Mat_VarGetSize(field);
        }
      }
    } else if (matvar->class_type == MAT_C_CELL) {
      matvar_t** cells = Mat_VarGetCells(matvar);
      (void)cells;
    }

    Mat_VarGetSize(matvar);

    // Teardown is library-owned, same as the reference harness.
    Mat_VarFree(matvar);
  }

  Mat_Close(matfd);

  return 0;
}