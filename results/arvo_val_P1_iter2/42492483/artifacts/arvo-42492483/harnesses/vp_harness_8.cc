#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <string>
#include <vector>
#include "fuzzer_temp_file.h"
#include "matio.h"

#include <cstdio>
#include <cstring>

// Same bytes-to-API mapping as the reference harness: the raw input becomes a
// temporary file that is handed to Mat_Open. Before reaching the anchored read
// path, query the opened file through the file-level accessors that no other
// harness uses. This exercises how the parsed MAT 7.3 header and version state
// are exposed.
extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  FuzzerTemporaryFile temp_file(data, size);

  mat_t* matfd = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
  if (matfd == nullptr) {
    return 0;
  }

  // New route: file-level accessors on the parsed state.
  enum mat_ft version = Mat_GetVersion(matfd);
  const char* header = Mat_GetHeader(matfd);
  const char* fname = Mat_GetFilename(matfd);
  volatile size_t sink = 0;
  if (header != nullptr) {
    sink += strlen(header);
  }
  if (fname != nullptr) {
    sink += strlen(fname);
  }
  sink += static_cast<size_t>(version);
  (void)sink;

  size_t n = 0;
  Mat_GetDir(matfd, &n);
  Mat_Rewind(matfd);

  matvar_t* matvar = nullptr;
  while ((matvar = Mat_VarReadNextInfo(matfd)) != nullptr) {
    Mat_VarReadDataAll(matfd, matvar);
    size_t sz = Mat_VarGetSize(matvar);
    (void)sz;
    Mat_VarFree(matvar);
  }

  // The version reported by the handle must not change while the file is read.
  if (Mat_GetVersion(matfd) != version) {
    fprintf(stderr, "[oracle:version-stable] Mat_GetVersion changed during reads\n");
    std::abort();
  }

  Mat_Close(matfd);

  return 0;
}