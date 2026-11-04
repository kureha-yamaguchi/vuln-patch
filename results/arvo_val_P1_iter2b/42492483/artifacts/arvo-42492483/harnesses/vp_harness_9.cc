#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <string>
#include <vector>

#include "fuzzer_temp_file.h"
#include "matio.h"

#include <cstdio>
#include <cstring>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Keep the reference harness byte-to-API mapping: raw bytes -> temp file.
    FuzzerTemporaryFile temp_file(data, size);

    mat_t *matfd = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
    if (matfd == nullptr) {
        return 0;
    }

    size_t n = 0;
    Mat_GetDir(matfd, &n);
    Mat_Rewind(matfd);

    // NEW ROUTE: drive each variable's data load through Mat_VarReadDataLinear,
    // which routes into ReadData -> Mat_VarRead73 (a path the reference harness,
    // which uses Mat_VarReadDataAll, does not walk). This exercises the same
    // compact/contig HDF5 read region but via the linear-read entry point.
    matvar_t *matvar = nullptr;
    while ((matvar = Mat_VarReadNextInfo(matfd)) != nullptr) {
        // Linear read: start=0, stride=1, read as many elements as declared.
        int edge = 1;
        if (matvar->rank > 0 && matvar->dims != nullptr) {
            // total number of elements
            size_t total = 1;
            for (int r = 0; r < matvar->rank; r++) {
                if (matvar->dims[r] > 0)
                    total *= matvar->dims[r];
            }
            if (total > 0 && total < (size_t)0x7fffffff)
                edge = (int)total;
        }

        // First exercise the uncovered linear read route.
        Mat_VarReadDataLinear(matfd, matvar, 0, 1, edge);

        // Then also drive the full read (anchors the known crash path if present).
        Mat_VarReadDataAll(matfd, matvar);

        Mat_VarGetSize(matvar);
        Mat_VarFree(matvar);
    }

    Mat_Close(matfd);

    return 0;
}