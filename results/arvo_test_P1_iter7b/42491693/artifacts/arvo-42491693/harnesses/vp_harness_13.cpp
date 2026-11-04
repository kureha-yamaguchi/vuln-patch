#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include "fuzzer_temp_file.h"
#include "matio_wrap.h"

#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

// Route H5: read-by-name. Instead of the GetDir/Rewind/ReadNextInfo/
// ReadDataAll loop used by MatioRead, enumerate the directory and call
// Mat_VarRead(mat, name) for each entry. For MAT 7.3 this goes through
// Mat_VarReadInfo -> ReadData -> Mat_VarRead73 -> Mat_H5ReadNextReferenceData,
// with mat->next_index reset/restored around each lookup, so the matvar state
// comes from a different producer than Mat_VarReadNextInfo.
//
// The fuzz bytes are written to the temp file unchanged, so the recorded PoC
// (an HDF5 / MAT 7.3 container) stays a valid seed.

static const size_t kMaxNames = 64;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 128)
    return 0;

  FuzzerTemporaryFile temp_file(data, size);

  mat_t *mat = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
  if (mat == nullptr)
    return 0;

  // Collect the names first. The array returned by Mat_GetDir is owned by
  // the mat handle, so copy the strings and never free the array.
  std::vector<std::string> names;
  size_t n = 0;
  char **dir = Mat_GetDir(mat, &n);
  if (dir != nullptr) {
    for (size_t i = 0; i < n && names.size() < kMaxNames; ++i) {
      if (dir[i] != nullptr)
        names.emplace_back(dir[i]);
    }
  }

  // Read every variable by name. On the fixed build the whole loop runs,
  // so the fuzzer keeps exploring this route.
  for (size_t i = 0; i < names.size(); ++i) {
    matvar_t *matvar = Mat_VarRead(mat, names[i].c_str());
    if (matvar != nullptr) {
      Mat_VarGetSize(matvar);
      Mat_VarFree(matvar);
    }
  }

  // Read the first name a second time. This re-runs the next_index
  // save/restore path in Mat_VarRead on a handle that was already used once.
  if (!names.empty()) {
    matvar_t *again = Mat_VarRead(mat, names[0].c_str());
    if (again != nullptr) {
      Mat_VarGetSize(again);
      Mat_VarFree(again);
    }
  }

  Mat_Close(mat);
  return 0;
}