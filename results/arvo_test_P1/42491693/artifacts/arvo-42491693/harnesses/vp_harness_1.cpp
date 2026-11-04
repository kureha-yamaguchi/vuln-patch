#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include "fuzzer_temp_file.h"
#include "matio_wrap.h"

// Drives the same file through several read orderings so that
// Mat_VarRead73 -> Mat_H5ReadNextReferenceData is reached from different
// handle states:
//   pass A: read every variable's data without calling Mat_GetDir first
//   pass B: Mat_GetDir, Rewind, read again
//   pass C: Rewind a second time on the same handle and read again
// Each matvar is freshly obtained from Mat_VarReadNextInfo, so data is
// read only once per matvar.

static void ReadAllVars(mat_t *matfd) {
  matvar_t *matvar = nullptr;
  int guard = 0;
  while ((matvar = Mat_VarReadNextInfo(matfd)) != nullptr) {
    Mat_VarReadDataAll(matfd, matvar);
    Mat_VarGetSize(matvar);
    Mat_VarFree(matvar);
    if (++guard > 4096)
      break;
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  FuzzerTemporaryFile temp_file(data, size);
  const char *fname = temp_file.filename();

  // Pass A: no directory scan before reading.
  {
    mat_t *matfd = Mat_Open(fname, MAT_ACC_RDONLY);
    if (matfd == nullptr)
      return 0;
    ReadAllVars(matfd);

    // Pass C: rewind same handle and re-read everything.
    Mat_Rewind(matfd);
    ReadAllVars(matfd);

    Mat_Close(matfd);
  }

  // Pass B: directory scan first (as the reference harness), then read,
  // then directory scan again after reads.
  {
    mat_t *matfd = Mat_Open(fname, MAT_ACC_RDONLY);
    if (matfd == nullptr)
      return 0;
    size_t n = 0;
    Mat_GetDir(matfd, &n);
    Mat_Rewind(matfd);
    ReadAllVars(matfd);
    Mat_Rewind(matfd);
    n = 0;
    Mat_GetDir(matfd, &n);
    Mat_Close(matfd);
  }

  return 0;
}