#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <string>
#include <vector>

#include "fuzzer_temp_file.h"
#include "matio.h"

// H2: Mat_H5ReadNextReferenceData is reached via Mat_VarRead73's STRUCT/CELL
// branch when fields have hdf5_ref>0. The route in is the normal public read
// path: Mat_Open -> Mat_VarReadNextInfo -> Mat_VarReadDataAll, which calls
// ReadData -> Mat_VarRead73. The recorded PoC must be fed to the API exactly as
// the reference harness does, so we keep (data,size) -> temp file -> Mat_Open
// unchanged, and drive the full read-data path which recurses through the
// struct/cell reference-dataset reader.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Keep the reference harness byte-to-API mapping exactly: whole buffer -> file.
  FuzzerTemporaryFile temp_file(data, size);

  mat_t *matfd = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
  if (matfd == nullptr) {
    return 0;
  }

  size_t n = 0;
  Mat_GetDir(matfd, &n);
  Mat_Rewind(matfd);

  // Drive the same read path as the reference harness. Mat_VarReadDataAll ->
  // ReadData -> Mat_VarRead73, whose STRUCT/CELL branch recurses into
  // Mat_H5ReadNextReferenceData for fields/cells whose hdf5_ref>0. This is the
  // most direct public route into the assigned sibling site. We deliberately do
  // NOT recurse into child field/cell pointers for freeing (the library owns
  // those), and we only free the top-level matvar the reference harness owns.
  matvar_t *matvar = nullptr;
  while ((matvar = Mat_VarReadNextInfo(matfd)) != nullptr) {
    // This is the call that reaches Mat_VarRead73 (and the reference-data
    // reader for struct/cell variables) through the public API.
    Mat_VarReadDataAll(matfd, matvar);

    Mat_VarFree(matvar);
  }

  Mat_Close(matfd);

  return 0;
}