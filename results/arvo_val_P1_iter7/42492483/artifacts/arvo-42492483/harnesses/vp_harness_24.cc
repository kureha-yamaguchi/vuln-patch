#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <string>
#include <vector>

#include "fuzzer_temp_file.h"
#include "matio.h"

// H6: Mat_VarFree sibling route.
//
// The reference harness drives the PoC into the crash via Mat_VarReadNextInfo
// + Mat_VarReadDataAll on a MAT 7.3 (HDF5) container. We keep that exact
// byte-to-API mapping so the recorded PoC still reaches the anchored read
// path. Around the anchor, we open a NEW ROUTE into the region through the
// Mat_VarReadNext (full read + inline free) entry point, driving the parsed
// struct/cell state through Mat_VarFree with its SafeMulDims/SafeMul
// num_fields * nelems iteration, and additionally through Mat_VarDuplicate
// so a struct/cell with a declared num_fields or dims that disagrees with the
// stored field/cell pointer array over-reads/over-frees the fields[] array.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    FuzzerTemporaryFile temp_file(data, size);

    // ---- Route A: reference byte-to-API mapping (keeps the PoC valid) ----
    {
        mat_t *matfd = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
        if (matfd != nullptr) {
            size_t n = 0;
            Mat_GetDir(matfd, &n);
            Mat_Rewind(matfd);

            matvar_t *matvar = nullptr;
            while ((matvar = Mat_VarReadNextInfo(matfd)) != nullptr) {
                // Anchored read path (where the PoC crashes).
                Mat_VarReadDataAll(matfd, matvar);
                Mat_VarGetSize(matvar);
                // Drive the parsed struct/cell through the Mat_VarFree site
                // with its num_fields/dims-trusting field iteration.
                Mat_VarFree(matvar);
            }
            Mat_Close(matfd);
        }
    }

    // ---- Route B: NEW route via Mat_VarReadNext (full data read) then
    //      Mat_VarDuplicate + Mat_VarFree, exercising the struct/cell
    //      field-array iteration twice over distinct allocations. ----
    {
        mat_t *matfd = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
        if (matfd != nullptr) {
            Mat_Rewind(matfd);

            matvar_t *matvar = nullptr;
            while ((matvar = Mat_VarReadNext(matfd)) != nullptr) {
                // Duplicate drives the same dims/num_fields trust through a
                // copy; freeing the duplicate exercises Mat_VarFree's
                // SafeMul(nelems, num_fields) field iteration on a freshly
                // allocated field array that must match the declared counts.
                matvar_t *dup = Mat_VarDuplicate(matvar, 1);
                if (dup != nullptr)
                    Mat_VarFree(dup);

                Mat_VarFree(matvar);
            }
            Mat_Close(matfd);
        }
    }

    return 0;
}