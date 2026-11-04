#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <string>
#include <vector>

#include "fuzzer_temp_file.h"
#include "matio.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  // Keep the reference harness's byte-to-API mapping exactly so the recorded
  // PoC remains a valid seed: the whole (data,size) is written to a temp file
  // and opened with Mat_Open / MAT_ACC_RDONLY.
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
    // NEW ROUTE: before reading the data, drive the struct/cell introspection
    // entry points on the info-only matvar. These exercise the same
    // dims/num_fields metadata that Mat_VarRead73 later trusts when sizing the
    // buffer it hands to H5Dread. Mat_VarGetStructFieldnames and
    // Mat_VarGetNumberOfFields read num_fields/field pointers directly from the
    // parsed metadata.
    if (matvar->class_type == MAT_C_STRUCT) {
      int nfields = Mat_VarGetNumberOfFields(matvar);
      char* const* names = Mat_VarGetStructFieldnames(matvar);
      if (names != nullptr && nfields > 0) {
        for (int f = 0; f < nfields && f < 64; f++) {
          // touch each declared field name pointer
          const char* nm = names[f];
          if (nm != nullptr) {
            volatile size_t l = 0;
            while (nm[l] != '\0' && l < 256) l++;
          }
        }
      }
    }

    // ANCHOR: read all the data. For the PoC this drives
    // Mat_VarRead73 -> H5Dread -> H5D__contig_read -> H5VM_memcpyvv, the known
    // overflow where the HDF5 layout size exceeds the trusted nbytes buffer.
    Mat_VarReadDataAll(matfd, matvar);

    // After the read, exercise struct-field / cell accessors on the fully read
    // variable: these walk into the field/cell matvars whose sizes were also
    // computed from trusted dims/num_fields in the same read path.
    if (matvar->class_type == MAT_C_STRUCT) {
      int nfields = Mat_VarGetNumberOfFields(matvar);
      char* const* names = Mat_VarGetStructFieldnames(matvar);
      if (names != nullptr && nfields > 0) {
        for (int f = 0; f < nfields && f < 64; f++) {
          if (names[f] != nullptr) {
            // Borrowed pointer (library-owned); do not free.
            matvar_t* field =
                Mat_VarGetStructFieldByName(matvar, names[f], 0);
            if (field != nullptr) {
              Mat_VarGetSize(field);
            }
          }
        }
      }
    } else if (matvar->class_type == MAT_C_CELL) {
      // Borrowed cell pointer (library-owned); do not free.
      matvar_t* cell = Mat_VarGetCell(matvar, 0);
      if (cell != nullptr) {
        Mat_VarGetSize(cell);
      }
    }

    Mat_VarGetSize(matvar);

    // Teardown exactly as the reference harness: free only the top-level,
    // library-owned matvar. We never free borrowed field/cell pointers and we
    // never duplicate-and-free (which would share and double-free data).
    Mat_VarFree(matvar);
  }

  Mat_Close(matfd);

  return 0;
}