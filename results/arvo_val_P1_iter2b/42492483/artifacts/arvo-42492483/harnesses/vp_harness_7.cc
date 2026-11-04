#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <string>
#include <vector>

#include "fuzzer_temp_file.h"
#include "matio.h"

// Explore a DIFFERENT public route into the crash region
// (ReadData -> Mat_VarRead73 -> H5Dread -> ... -> memcpy):
// instead of the generic Mat_VarReadDataAll/Mat_VarReadNext walk that the
// accepted harnesses use, we drive the same parsed MAT-file state through
// the by-name info lookup (Mat_VarReadInfo) and the linear-slab reader
// (Mat_VarReadDataLinear), plus the full Mat_VarRead by-name path.
//
// These are public entry points not called by any accepted harness, and they
// reach the same internal ReadData / Mat_VarRead73 code along call paths the
// existing targets do not take.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    FuzzerTemporaryFile temp_file(data, size);

    mat_t *matfd = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
    if (matfd == nullptr) {
        return 0;
    }

    // Enumerate the directory of variable names. Mat_GetDir returns an
    // array of NUL-terminated names owned by the mat_t.
    size_t ndir = 0;
    char **dir = Mat_GetDir(matfd, &ndir);

    // ROUTE 1: by-name info + linear read.
    // For each named variable, read its header via Mat_VarReadInfo (a public
    // entry point none of the accepted harnesses call), then pull the data
    // with Mat_VarReadDataLinear -- a distinct reader that walks into
    // ReadData -> Mat_VarRead73 with a start/stride/edge subset, exercising
    // the same H5Dread path as the original crash through a different slab
    // computation.
    if (dir != nullptr) {
        for (size_t i = 0; i < ndir; i++) {
            if (dir[i] == nullptr)
                continue;

            Mat_Rewind(matfd);
            matvar_t *vinfo = Mat_VarReadInfo(matfd, dir[i]);
            if (vinfo == nullptr)
                continue;

            // Compute total element count from the header dims so we can ask
            // the linear reader for the whole range -- this forces the
            // read/copy path identical in effect to a full read, but through
            // the linear entry point rather than ReadDataAll.
            int start  = 0;
            int stride = 1;
            int edge   = 1;
            if (vinfo->rank > 0 && vinfo->dims != NULL) {
                size_t total = 1;
                for (int r = 0; r < vinfo->rank; r++) {
                    total *= vinfo->dims[r];
                }
                // Clamp to int range for the API.
                if (total > 0x7fffffffu)
                    total = 0x7fffffffu;
                edge = (int)total;
                if (edge < 1)
                    edge = 1;
            }

            Mat_VarReadDataLinear(matfd, vinfo, start, stride, edge);

            Mat_VarGetSize(vinfo);
            Mat_VarFree(vinfo);
        }

        // ROUTE 2: by-name full read via Mat_VarRead.
        // Mat_VarRead (name-based) combines ReadInfo + ReadData and reaches
        // ReadData -> Mat_VarRead73 by a different call order than the
        // info-then-ReadDataAll walk used by the existing harnesses.
        for (size_t i = 0; i < ndir; i++) {
            if (dir[i] == nullptr)
                continue;

            Mat_Rewind(matfd);
            matvar_t *v = Mat_VarRead(matfd, dir[i]);
            if (v != nullptr) {
                Mat_VarGetSize(v);
                Mat_VarFree(v);
            }
        }
    }

    Mat_Close(matfd);
    return 0;
}