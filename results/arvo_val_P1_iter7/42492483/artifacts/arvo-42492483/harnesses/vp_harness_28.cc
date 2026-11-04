#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <string>
#include <vector>
#include "fuzzer_temp_file.h"
#include "matio.h"

#include <cstdio>
#include <cstring>

// H6: probe the "trust dims/num_fields matches the real field/cell pointer
// array" assumption shared by Mat_VarFree and Mat_VarRead73's struct branch.
// We keep the reference harness's exact byte->API mapping so the recorded PoC
// still drives Mat_VarReadDataAll -> Mat_VarRead73 and reproduces the known
// read-path overflow, then add an oracle + extra struct/cell traversal that
// opens a new route into the region.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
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
    // --- NEW ROUTE: inspect struct/cell metadata BEFORE reading data, so we
    // exercise the num_fields/dims trust relation that H6 (Mat_VarFree) and
    // the struct branch of Mat_VarRead73 both assume.  This runs on the fixed
    // build where the read overflow is gone, letting the fuzzer explore here.
    if (matvar->class_type == MAT_C_STRUCT) {
      unsigned nf = Mat_VarGetNumberOfFields(matvar);
      char* const* names = Mat_VarGetStructFieldNames(matvar);
      // ORACLE: the number of fields reported must be consistent with the
      // presence of a field-name table.  A matvar claiming fields but exposing
      // no name table (or vice versa) signals the dims/num_fields metadata was
      // trusted without matching the real stored field array -- the exact
      // violation H6 is built around.
      if (nf > 0 && names == nullptr) {
        fprintf(stderr,
                "[oracle:struct-fields] num_fields=%u but no field-name "
                "table\n",
                nf);
        std::abort();
      }
      // Touch each declared field name pointer within the declared count.
      if (names != nullptr) {
        for (unsigned i = 0; i < nf; i++) {
          const char* fn = names[i];
          if (fn != nullptr) {
            volatile size_t l = strlen(fn);
            (void)l;
          }
        }
      }
    }

    // --- ANCHOR: identical to the reference harness's mapping.  This is the
    // call that drives the PoC into Mat_VarRead73 -> H5Dread and reproduces
    // the recorded overflow on the vulnerable build.
    Mat_VarReadDataAll(matfd, matvar);

    // After data is read, re-check struct field accessors: on a well-formed
    // file each declared field must be retrievable; a NULL within range while
    // claiming that many fields is another expression of the same unchecked
    // count assumption.
    if (matvar->class_type == MAT_C_STRUCT) {
      unsigned nf = Mat_VarGetNumberOfFields(matvar);
      char* const* names = Mat_VarGetStructFieldNames(matvar);
      if (names != nullptr) {
        for (unsigned i = 0; i < nf; i++) {
          if (names[i] == nullptr)
            continue;
          // Reach into the struct via a different public entry point than the
          // other harnesses' index-based path.
          matvar_t* field =
              Mat_VarGetStructFieldByName(matvar, names[i], 0);
          (void)field;  // library-owned; do not free.
        }
      }
    }

    Mat_VarGetSize(matvar);

    // Teardown via the public API, same as the reference harness.
    Mat_VarFree(matvar);
  }

  Mat_Close(matfd);

  return 0;
}