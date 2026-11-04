#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <string>
#include <vector>

#include "fuzzer_temp_file.h"
#include "matio.h"

// Explore struct/cell children to drive reference-read paths
// (Mat_H5ReadNextReferenceData / recursive Mat_VarRead73).
static void explore_children(mat_t *mat, matvar_t *matvar, int depth) {
    if (matvar == nullptr || depth > 4)
        return;

    // Force full data read for this variable (routes into ReadData ->
    // Mat_VarRead73 -> H5Dread for the HDF5/7.3 backend).
    Mat_VarReadDataAll(mat, matvar);
    Mat_VarGetSize(matvar);

    // Struct fields: reach Mat_VarGetStructFieldByIndex and recurse.
    int nfields = Mat_VarGetNumberOfFields(matvar);
    if (nfields > 0) {
        size_t nelems = 1;
        for (int d = 0; d < matvar->rank; d++) {
            if (matvar->dims[d] == 0) { nelems = 0; break; }
            nelems *= matvar->dims[d];
        }
        // Clamp to a sane upper bound to avoid runaway iteration.
        if (nelems > 64) nelems = 64;
        for (size_t e = 0; e < nelems; e++) {
            for (int f = 0; f < nfields; f++) {
                matvar_t *field =
                    Mat_VarGetStructFieldByIndex(matvar, (size_t)f, e);
                if (field != nullptr)
                    explore_children(mat, field, depth + 1);
            }
        }
    }

    // Cell arrays: reach Mat_VarGetCell and recurse.
    if (matvar->class_type == MAT_C_CELL) {
        size_t nelems = 1;
        for (int d = 0; d < matvar->rank; d++) {
            if (matvar->dims[d] == 0) { nelems = 0; break; }
            nelems *= matvar->dims[d];
        }
        if (nelems > 64) nelems = 64;
        for (size_t e = 0; e < nelems; e++) {
            matvar_t *cell = Mat_VarGetCell(matvar, (int)e);
            if (cell != nullptr)
                explore_children(mat, cell, depth + 1);
        }
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    FuzzerTemporaryFile temp_file(data, size);

    mat_t *matfd = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
    if (matfd == nullptr) {
        return 0;
    }

    size_t n = 0;
    Mat_GetDir(matfd, &n);
    Mat_Rewind(matfd);

    // --- ANCHOR: keep the reference harness's byte-to-API mapping exactly.
    // Walk variable info and force the full data read for each. For the
    // HDF5/7.3 backend this routes ReadData -> Mat_VarRead73 -> H5Dread,
    // the exact path the recorded PoC crashes on.
    matvar_t *info;
    while ((info = Mat_VarReadNextInfo(matfd)) != nullptr) {
        Mat_VarReadDataAll(matfd, info);
        Mat_VarGetSize(info);
        // Dive into struct/cell children to reach the reference-read
        // siblings (Mat_H5ReadNextReferenceData, recursive Mat_VarRead73)
        // that the generic reference harness never descends into.
        explore_children(matfd, info, 0);
        Mat_VarFree(info);
    }

    // --- NEW ROUTE: drive the same parsed file through Mat_VarRead (by
    // name), a distinct public entry point into ReadData/Mat_VarRead73
    // not used by the reference harness. On the fixed build (where the
    // anchored crash is gone) this explores the by-name read path and its
    // struct/cell children independently.
    Mat_Rewind(matfd);
    size_t dir_count = 0;
    char **dir = Mat_GetDir(matfd, &dir_count);
    if (dir != nullptr) {
        for (size_t i = 0; i < dir_count; i++) {
            if (dir[i] == nullptr)
                continue;
            matvar_t *mv = Mat_VarRead(matfd, dir[i]);
            if (mv != nullptr) {
                explore_children(matfd, mv, 0);
                Mat_VarFree(mv);
            }
        }
    }

    Mat_Close(matfd);
    return 0;
}