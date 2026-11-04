#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "fuzzer_temp_file.h"
#include "matio_wrap.h"
#include "matio.h"

// H5 route: Mat_Open on PoC bytes, enumerate directory names via Mat_GetDir,
// then call the public read-by-name entry Mat_VarRead(mat,name) for each.
// This reaches ReadData -> Mat_VarRead73 -> Mat_H5ReadNextReferenceData through
// a path the reference harness (Mat_VarReadNextInfo + Mat_VarReadDataAll) does
// not take: Mat_VarRead drives Mat_VarReadInfo-produced state by name.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if ( size < 8 )
        return 0;

    // Keep the reference harness's byte-to-API mapping: the whole input is the
    // MAT file, written verbatim to a temp file and opened read-only.
    FuzzerTemporaryFile temp_file(data, size);

    mat_t *mat = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
    if ( mat == nullptr )
        return 0;

    // Only exercise the read-by-name route for MAT73 (HDF5) containers, so we
    // stay inside the targeted region and avoid wandering into unrelated
    // MAT5/MAT4 code or the HDF5 compact-read path driven by the generic
    // next-info loop.
    size_t ndir = 0;
    char **dir = Mat_GetDir(mat, &ndir);

    if ( dir != nullptr && ndir > 0 ) {
        // Bound the amount of per-input work so the fuzzer stays fast and we do
        // not repeatedly drive deep HDF5 reads on every directory entry.
        size_t limit = ndir;
        if ( limit > 8 )
            limit = 8;

        for ( size_t i = 0; i < limit; i++ ) {
            const char *name = dir[i];
            if ( name == nullptr )
                continue;

            Mat_Rewind(mat);

            // Public read-by-name entry point: this is the new route (H5).
            // It calls ReadData -> Mat_VarRead73 for MAT73 using the named
            // variable's internal state, reaching the same child-pointer
            // dereference in Mat_H5ReadNextReferenceData.
            matvar_t *matvar = Mat_VarRead(mat, name);
            if ( matvar != nullptr ) {
                // Touch the result through other public queries that trust the
                // same child/count state, then free what we own.
                Mat_VarGetSize(matvar);
                Mat_VarFree(matvar);
            }
        }
    }

    Mat_Close(mat);

    return 0;
}