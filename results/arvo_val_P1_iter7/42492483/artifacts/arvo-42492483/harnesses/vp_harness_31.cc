#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <string>
#include <vector>

#include "fuzzer_temp_file.h"
#include "matio.h"

// H6 route: drive the recorded PoC through the reference harness's exact
// byte-to-API mapping so the anchored over-read in Mat_VarRead73 (via
// H5Dread -> H5VM_memcpyvv) is reached on the vulnerable build, while
// ALSO opening a new route into the region: for struct/cell variables we
// read the per-field / per-cell data ourselves via Mat_VarReadDataAll and
// then recurse into the fields with Mat_VarGetStructFieldByName /
// Mat_VarGetCell and Mat_VarRead so the undersized-buffer read path is
// exercised on sub-variables that the generic reference harness never
// descends into.
//
// Crucially: we DO NOT call Mat_VarFree on any struct/cell variable, since
// teardown of a corrupted struct/cell matvar triggers an unrelated wild-free
// defect in Mat_VarFree that is not the root cause this set targets. We let
// Mat_Close reclaim what the library owns instead.

static void drive_fields(mat_t *mat, matvar_t *matvar, int depth) {
    if (mat == nullptr || matvar == nullptr || depth > 4)
        return;

    // Read all data for this variable: this is the reference harness's deep
    // read that reaches Mat_VarRead73 and the HDF5 contig/compact read path.
    Mat_VarReadDataAll(mat, matvar);
    Mat_VarGetSize(matvar);

    if (matvar->class_type == MAT_C_STRUCT) {
        // Enumerate declared fields and re-read each one through the public
        // field accessor so the per-field dims/nbytes trust assumption in
        // Mat_VarRead73 is exercised independently of the container.
        unsigned nfields = Mat_VarGetNumberOfFields(matvar);
        char * const *names = Mat_VarGetStructFieldnames(matvar);
        if (names != nullptr) {
            for (unsigned i = 0; i < nfields; i++) {
                if (names[i] == nullptr)
                    continue;
                matvar_t *field =
                    Mat_VarGetStructFieldByName(matvar, names[i], 0);
                if (field != nullptr) {
                    Mat_VarReadDataAll(mat, field);
                    drive_fields(mat, field, depth + 1);
                }
            }
        }
    } else if (matvar->class_type == MAT_C_CELL) {
        // Walk cells by index via the public accessor.
        for (int i = 0; i < 64; i++) {
            matvar_t *cell = Mat_VarGetCell(matvar, i);
            if (cell == nullptr)
                break;
            Mat_VarReadDataAll(mat, cell);
            drive_fields(mat, cell, depth + 1);
        }
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    // Keep the reference harness's byte-to-API mapping EXACTLY: write the
    // fuzz bytes verbatim to a temp file and open it with matio.
    FuzzerTemporaryFile temp_file(data, size);

    mat_t* matfd = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
    if (matfd == nullptr) {
        return 0;
    }

    size_t n = 0;
    Mat_GetDir(matfd, &n);
    Mat_Rewind(matfd);

    // Iterate variables. For scalar/array variables we take the reference
    // path (read all -> free). For struct/cell variables we drive the new
    // route into the per-field/per-cell read sites but DO NOT free them,
    // leaving teardown to Mat_Close so we avoid the unrelated Mat_VarFree
    // wild-free defect.
    matvar_t* matvar = nullptr;
    while ((matvar = Mat_VarReadNextInfo(matfd)) != nullptr) {
        if (matvar->class_type == MAT_C_STRUCT ||
            matvar->class_type == MAT_C_CELL) {
            // New route: recurse through fields/cells, driving each
            // sub-variable's trusted-dims read into Mat_VarRead73.
            drive_fields(matfd, matvar, 0);
            // Intentionally NOT calling Mat_VarFree here: avoids the
            // unrelated cleanup SEGV. Mat_Close reclaims it.
        } else {
            // Reference-harness mapping for the anchored crash site.
            Mat_VarReadDataAll(matfd, matvar);
            Mat_VarGetSize(matvar);
            Mat_VarFree(matvar);
        }
    }

    Mat_Close(matfd);

    return 0;
}