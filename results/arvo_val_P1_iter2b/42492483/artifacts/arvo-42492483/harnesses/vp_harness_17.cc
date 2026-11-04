#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <string>
#include <vector>

#include "fuzzer_temp_file.h"
#include "matio.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    FuzzerTemporaryFile temp_file(data, size);

    mat_t* matfd = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
    if (matfd == nullptr) {
        return 0;
    }

    // Derive a start/stride/edge from the first few bytes so the fuzzer can
    // steer the linear read window independently of the variable's own dims.
    int start = 0, stride = 1, edge = 1;
    if (size >= 3) {
        start  = (int)(data[0] & 0x7f);
        stride = (int)(data[1] & 0x0f) + 1;
        edge   = (int)(data[2] & 0x7f) + 1;
    }

    // Build the directory first (same as reference setup).
    size_t ndir = 0;
    char** dir = Mat_GetDir(matfd, &ndir);
    Mat_Rewind(matfd);

    // Route A: for each named entry, read its info then drive a *linear*
    // partial read through Mat_VarReadDataLinear. This enters ReadData ->
    // Mat_VarRead73 -> H5Dread via a path the generic harness never takes,
    // and the start/stride/edge window exercises bounds assumptions in the
    // HDF5 scatter/gather read differently than a full read.
    if (dir != nullptr) {
        for (size_t i = 0; i < ndir; i++) {
            if (dir[i] == nullptr)
                continue;

            matvar_t* info = Mat_VarReadInfo(matfd, dir[i]);
            if (info == nullptr)
                continue;

            int s = start, st = stride, e = edge;
            // Keep the window plausible for the variable's element count
            // without over-constraining it (we *want* to probe edges).
            Mat_VarReadDataLinear(matfd, info, s, st, e);

            Mat_VarGetSize(info);
            Mat_VarFree(info);
        }
    }

    Mat_Rewind(matfd);

    // Route B (anchor): stream variables with the reference bytes-to-API
    // mapping so the recorded PoC still reaches the known crash site through
    // the full-read path Mat_VarReadDataAll -> ReadData -> Mat_VarRead73.
    matvar_t* matvar = nullptr;
    while ((matvar = Mat_VarReadNextInfo(matfd)) != nullptr) {
        // First attempt a linear read on the freshly-parsed info, which
        // populates dims/layout and dispatches into the HDF5 read region.
        Mat_VarReadDataLinear(matfd, matvar, start, stride, edge);

        // Then the full read (the original crashing call path).
        Mat_VarReadDataAll(matfd, matvar);
        Mat_VarGetSize(matvar);
        Mat_VarFree(matvar);
    }

    Mat_Close(matfd);

    return 0;
}