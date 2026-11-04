#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <string>
#include <vector>

#include "fuzzer_temp_file.h"
#include "matio.h"

// H2: drive the MAT v7.3 numeric branch of Mat_VarRead73 via a DIFFERENT
// public entry path than the reference harness, so the same dims-vs-layout
// mismatch is reached through Mat_VarReadInfo + Mat_VarRead (not
// Mat_VarReadNextInfo + Mat_VarReadDataAll).

static void explore_var(mat_t *mat, matvar_t *matvar) {
    if (matvar == nullptr)
        return;

    // Recurse into struct/cell members to reach reference / field datasets
    // (Mat_H5ReadNextReferenceData / nested Mat_VarRead73 numeric branches).
    if (matvar->class_type == MAT_C_STRUCT) {
        int nfields = Mat_VarGetNumberOfFields(matvar);
        if (nfields > 0) {
            // Bound iteration to keep per-input work small.
            int limit = nfields > 64 ? 64 : nfields;
            for (int i = 0; i < limit; i++) {
                matvar_t *field = Mat_VarGetStructFieldByIndex(matvar, i, 0);
                explore_var(mat, field);
            }
        }
    } else if (matvar->class_type == MAT_C_CELL) {
        matvar_t *cell = Mat_VarGetCell(matvar, 0);
        if (cell != matvar)
            explore_var(mat, cell);
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Keep the reference harness's byte-to-API mapping for the PoC: raw bytes
    // become a temp file passed to Mat_Open.
    FuzzerTemporaryFile temp_file(data, size);

    mat_t *matfd = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
    if (matfd == nullptr) {
        return 0;
    }

    // NEW ROUTE: enumerate directory then open each variable's info by name,
    // and read the full data via Mat_VarRead (name-based read path) instead of
    // the reference harness's Mat_VarReadNextInfo/Mat_VarReadDataAll stream.
    size_t n = 0;
    char **dir = Mat_GetDir(matfd, &n);

    if (dir != nullptr && n > 0) {
        // Bound the number of variables processed per input.
        size_t limit = n > 128 ? 128 : n;
        for (size_t i = 0; i < limit; i++) {
            if (dir[i] == nullptr)
                continue;

            // Mat_VarReadInfo populates dims/class/nbytes metadata from the
            // HDF5 dataset without reading the payload.
            matvar_t *info = Mat_VarReadInfo(matfd, dir[i]);
            if (info != nullptr)
                Mat_VarFree(info);

            // Mat_VarRead triggers the actual read (Mat_VarRead73 numeric
            // branch -> H5Dread -> compact/contig read -> memcpy) through the
            // name-based open path (H5Dopen with hdf5_name set).
            matvar_t *matvar = Mat_VarRead(matfd, dir[i]);
            if (matvar != nullptr) {
                explore_var(matfd, matvar);
                Mat_VarGetSize(matvar);
                Mat_VarFree(matvar);
            }
        }
    } else {
        // Fallback to the sequential path so the PoC is still driven to the
        // read even if directory enumeration yields nothing usable.
        Mat_Rewind(matfd);
        matvar_t *matvar = nullptr;
        size_t guard = 0;
        while ((matvar = Mat_VarReadNext(matfd)) != nullptr) {
            explore_var(matfd, matvar);
            Mat_VarGetSize(matvar);
            Mat_VarFree(matvar);
            if (++guard > 256)
                break;
        }
    }

    Mat_Close(matfd);
    return 0;
}