#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <string>
#include <vector>

#include "fuzzer_temp_file.h"
#include "matio.h"

// H2: Mat_H5ReadNextReferenceData.
//
// Route: open the MAT 7.3 (HDF5) buffer, walk every top-level variable, and
// for STRUCT/CELL variables force the full data read.  Mat_VarReadDataAll on a
// struct/cell whose fields carry hdf5_ref>0 drives Mat_VarRead73's struct/cell
// branch, which calls Mat_H5ReadNextReferenceData -> recurses into
// Mat_VarRead73 and ultimately H5Dread.  The root cause we probe is the trust
// that matvar->nbytes (computed from the declared dims) matches the actual
// HDF5 dataset layout; a reference whose target layout exceeds the allocated
// buffer overflows in the compact/contiguous read path.
//
// To keep the recorded PoC as a valid seed we feed (data, size) to Mat_Open
// exactly as the reference harness does (via a temp file, unmodified bytes).
//
// The feedback said that freeing half-built matvars (Mat_VarFree during
// teardown) triggers an UNRELATED wild-free crash.  To steer away from that
// cleanup defect we do NOT free the matvars we read here; the library still
// owns them and Mat_Close will dispose of whatever it can.  We avoid the
// top-level Mat_VarFree path entirely so our crashes come from the read/copy
// region, not from the separate cleanup logic.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 128)
    return 0;

  FuzzerTemporaryFile temp_file(data, size);

  mat_t *matfd = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
  if (matfd == nullptr)
    return 0;

  // Drive the same read path the reference harness uses, but concentrate on
  // struct/cell variables so the reference-dataset branch of Mat_VarRead73
  // (-> Mat_H5ReadNextReferenceData) is exercised.
  matvar_t *matvar = nullptr;
  while ((matvar = Mat_VarReadNextInfo(matfd)) != nullptr) {
    // Force the full data read: for struct/cell this walks the field/cell
    // matvars and, where hdf5_ref>0, enters Mat_H5ReadNextReferenceData.
    Mat_VarReadDataAll(matfd, matvar);

    // Deliberately DO NOT call Mat_VarFree(matvar): the teardown path has an
    // unrelated wild-free defect on half-built matvars.  We let Mat_Close
    // reclaim what it owns instead.
  }

  Mat_Close(matfd);

  return 0;
}