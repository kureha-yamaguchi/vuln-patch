#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <string>
#include <vector>

#include "fuzzer_temp_file.h"
#include "matio.h"

// H6: drive the HDF5 struct/cell read + size/introspection path, keeping the
// reference harness's exact byte-to-API mapping so the recorded PoC still
// reaches Mat_VarRead73 -> H5Dread (the anchored crash). The new route is the
// struct-field / cell introspection + Mat_VarGetSize work performed on the same
// library-owned matvar before the anchored read-all call.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  // Exact reference mapping: whole (data,size) -> temp file -> Mat_Open.
  FuzzerTemporaryFile temp_file(data, size);

  mat_t* matfd = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
  if (matfd == nullptr) {
    return 0;
  }

  size_t n = 0;
  Mat_GetDir(matfd, &n);
  Mat_Rewind(matfd);

  matvar_t* matvar = nullptr;
  while ((matvar = Mat_VarReadNextInfo(matfd)) != nullptr) {
    // --- NEW ROUTE: introspect the metadata BEFORE reading data. ---
    // This exercises Mat_VarGetNumberOfFields / Mat_VarGetStructFieldByIndex /
    // Mat_VarGetStructFieldnames against the declared (and possibly inflated)
    // rank/dims/num_fields taken straight from the file, driving the same
    // "trust dims/num_fields" assumption that the region shares.
    if (matvar->class_type == MAT_C_STRUCT) {
      unsigned nfields = Mat_VarGetNumberOfFields(matvar);
      char* const* names = Mat_VarGetStructFieldnames(matvar);
      (void)names;
      // Only touch the metadata-derived field slots that the library has
      // actually populated here (info stage); do not dereference data arrays
      // ourselves so we don't manufacture an unrelated teardown SEGV.
      for (unsigned f = 0; f < nfields; ++f) {
        matvar_t* fv = Mat_VarGetStructFieldByIndex(matvar, f, 0);
        (void)fv;
      }
    }

    // --- ANCHOR: identical to the reference harness. This is the call that
    // drives Mat_VarRead73 -> H5Dread -> H5D__compact_readvv over-read for the
    // recorded PoC. Keep it byte-for-byte compatible. ---
    Mat_VarReadDataAll(matfd, matvar);

    // Post-read exploration: size computation walks dims/num_fields again on a
    // now-populated matvar, another consumer of the same trusted counts.
    Mat_VarGetSize(matvar);

    Mat_VarFree(matvar);
  }

  // Second pass via a different public read entry point (Mat_VarReadNext),
  // which combines the info+data read in one call and takes another path into
  // Mat_VarRead73 / Mat_H5ReadNextReferenceData for struct/cell members.
  Mat_Rewind(matfd);
  matvar_t* mv2 = nullptr;
  while ((mv2 = Mat_VarReadNext(matfd)) != nullptr) {
    Mat_VarGetSize(mv2);
    Mat_VarFree(mv2);
  }

  Mat_Close(matfd);
  return 0;
}