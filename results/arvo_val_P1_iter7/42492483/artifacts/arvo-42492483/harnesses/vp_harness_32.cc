#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <string>
#include <vector>

#include "fuzzer_temp_file.h"
#include "matio.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  // Keep the reference harness's byte-to-API mapping EXACTLY so the recorded
  // PoC still drives Mat_VarRead73 the same way: raw bytes -> temp file ->
  // Mat_Open -> Mat_VarReadNextInfo -> Mat_VarReadDataAll.
  if (size < 8)
    return 0;

  FuzzerTemporaryFile temp_file(data, size);

  mat_t* matfd = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
  if (matfd == nullptr) {
    return 0;
  }

  // Carve one control byte from the fuzz input to select which additional
  // public route we take into the region (around the anchored read call).
  const uint8_t route = data[0];

  size_t n = 0;
  Mat_GetDir(matfd, &n);
  Mat_Rewind(matfd);

  matvar_t* matvar = nullptr;
  while ((matvar = Mat_VarReadNextInfo(matfd)) != nullptr) {
    // NEW ROUTE: before reading data generically, exercise a different public
    // entry point that drives the SAME trusted-dims/nbytes assumption into the
    // HDF5 read path. Mat_VarRead(mat, name) re-reads the named variable from
    // scratch (ReadData -> Mat_VarRead73), a distinct call chain from the
    // reference harness's Mat_VarReadDataAll on an info-only matvar.
    const char* name = matvar->name;

    if ((route & 0x01) && name != nullptr) {
      // Mat_VarRead opens the variable by name and reads its full data,
      // routing through ReadData -> Mat_VarRead73 -> H5Dread, exercising the
      // same unchecked dims/storage-size assumption via a NEW entry point
      // that the reference harness never calls.
      matvar_t* by_name = Mat_VarRead(matfd, name);
      if (by_name != nullptr) {
        // Query metadata only; avoid driving struct/cell teardown here.
        Mat_VarGetSize(by_name);
        Mat_VarFree(by_name);
      }
    }

    if (route & 0x02) {
      // Duplicate the info-only matvar: Mat_VarDuplicate copies rank*dims and
      // nbytes-derived fields, trusting dims/rank consistency. This drives the
      // same assumption through yet another public entry point before the
      // anchored read.
      matvar_t* dup = Mat_VarDuplicate(matvar, 0 /*opt: no data copy*/);
      if (dup != nullptr) {
        Mat_VarFree(dup);
      }
    }

    // ANCHOR: the reference harness's exact data-read call. For the recorded
    // PoC this reaches Mat_VarRead73 -> H5Dread -> H5D__compact_readvv ->
    // H5VM_memcpyvv and reproduces the known heap-buffer-overflow, confirming
    // the PoC is still a valid seed. On a fixed build this returns and the
    // NEW routes above keep being explored by mutations.
    Mat_VarReadDataAll(matfd, matvar);

    Mat_VarGetSize(matvar);

    Mat_VarFree(matvar);
  }

  Mat_Close(matfd);

  return 0;
}