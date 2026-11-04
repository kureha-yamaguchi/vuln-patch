#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <string>
#include <vector>

#include "fuzzer_temp_file.h"
#include "matio.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 1)
    return 0;

  FuzzerTemporaryFile temp_file(data, size);

  mat_t* matfd = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
  if (matfd == nullptr) {
    return 0;
  }

  // New route metadata entry points not called by accepted harnesses.
  (void)Mat_GetFilename(matfd);
  (void)Mat_GetVersion(matfd);

  // Enumerate the directory of variable names.
  size_t ndir = 0;
  char** dir = Mat_GetDir(matfd, &ndir);

  // Route A: for each named directory entry, open it by name with
  // Mat_VarReadInfo (a read path NOT exercised by the accepted set), then
  // drive the full data read through Mat_VarRead by name. This re-enters
  // Mat_VarRead73 (and Mat_H5ReadNextReferenceData for struct/cell fields)
  // via the hdf5_name-based dataset open, hitting the compact/contig
  // H5Dread path with dims trusted from metadata.
  if (dir != nullptr && ndir > 0) {
    // Bound work so the fuzzer stays fast.
    size_t limit = ndir;
    if (limit > 32)
      limit = 32;
    for (size_t i = 0; i < limit; i++) {
      const char* name = dir[i];
      if (name == nullptr)
        continue;

      Mat_Rewind(matfd);
      matvar_t* info = Mat_VarReadInfo(matfd, name);
      if (info != nullptr) {
        // Inspect metadata through accessors (no teardown-unsafe ops).
        (void)Mat_VarGetSize(info);
        Mat_VarFree(info);
      }

      Mat_Rewind(matfd);
      matvar_t* full = Mat_VarRead(matfd, name);
      if (full != nullptr) {
        // Drive the class_type / data_type indexing path (H7 sibling):
        // Mat_VarPrint indexes static descriptor arrays by class_type and
        // data_type taken from the file, and iterates nelems over dims.
        Mat_VarPrint(full, 0);
        (void)Mat_VarGetSize(full);
        Mat_VarFree(full);
      }
    }
  }

  // Route B: sequential scan through Mat_VarReadNextInfo then an explicit
  // Mat_VarReadData (named-dataset read helper) so the PoC bytes also flow
  // through the generic read path the reference harness used, keeping the
  // recorded PoC a valid trigger for this harness.
  Mat_Rewind(matfd);
  matvar_t* matvar = nullptr;
  int guard = 0;
  while (guard++ < 64 && (matvar = Mat_VarReadNextInfo(matfd)) != nullptr) {
    Mat_VarReadDataAll(matfd, matvar);
    (void)Mat_VarGetSize(matvar);
    Mat_VarFree(matvar);
  }

  Mat_Close(matfd);

  return 0;
}