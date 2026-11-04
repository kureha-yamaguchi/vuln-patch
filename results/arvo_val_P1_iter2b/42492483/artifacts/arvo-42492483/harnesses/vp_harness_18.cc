#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <string>
#include <vector>

#include "fuzzer_temp_file.h"
#include "matio.h"

// This harness opens a NEW ROUTE into the Mat_VarRead73 region:
// instead of Mat_VarReadDataAll (which the reference harness already drives),
// it uses Mat_VarReadInfo + Mat_VarReadData with an explicit hyperslab
// selection (start/stride/edge) and Mat_VarReadDataLinear with start/stride/edge
// linear selection. These exercise ReadData() -> Mat_VarRead73() along
// selection paths the generic reader does not take, driving the same parsed
// HDF5 state (layout/dims) into the compact/contiguous read copy loop where the
// known heap-buffer-overflow lives.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    FuzzerTemporaryFile temp_file(data, size);

    mat_t *matfd = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
    if (matfd == nullptr) {
        return 0;
    }

    size_t n = 0;
    Mat_GetDir(matfd, &n);
    Mat_Rewind(matfd);

    // First pass: read each variable's info, then drive partial/sliced reads.
    matvar_t *matvar = nullptr;
    while ((matvar = Mat_VarReadNextInfo(matfd)) != nullptr) {
        // Try a hyperslab read (start/stride/edge) before the full read.
        if (matvar->rank > 0 && matvar->rank < 32 && matvar->dims != nullptr) {
            int rank = matvar->rank;
            std::vector<int> start(rank, 0);
            std::vector<int> stride(rank, 1);
            std::vector<int> edge(rank, 1);
            for (int i = 0; i < rank; i++) {
                size_t d = matvar->dims[i];
                if (d == 0) d = 1;
                edge[i] = (int)(d > 2 ? 2 : d);
            }
            // Allocate a destination buffer sized to the selection.
            size_t nsel = 1;
            for (int i = 0; i < rank; i++) nsel *= (size_t)edge[i];
            size_t elem = Mat_SizeOfClass(matvar->class_type);
            if (elem == 0) elem = 1;
            if (nsel < (size_t)(1 << 24)) {
                void *buf = malloc(nsel * elem * (matvar->isComplex ? 2 : 1));
                if (buf != nullptr) {
                    Mat_VarReadData(matfd, matvar,
                                    matvar->isComplex ? (void*)buf : buf,
                                    start.data(), stride.data(), edge.data());
                    free(buf);
                }
            }

            // Linear read: start, stride, edge over the flattened element space.
            size_t total = 1;
            for (int i = 0; i < rank; i++) {
                size_t d = matvar->dims[i];
                if (d == 0) d = 1;
                total *= d;
            }
            int lstart = 0;
            int lstride = 1;
            int ledge = (int)(total > 4 ? 4 : total);
            if (ledge > 0 && (size_t)ledge < (size_t)(1 << 24)) {
                void *lbuf = malloc((size_t)ledge * elem * (matvar->isComplex ? 2 : 1));
                if (lbuf != nullptr) {
                    Mat_VarReadDataLinear(matfd, matvar, lbuf, lstart, lstride, ledge);
                    free(lbuf);
                }
            }
        }

        // Finally the full read (reaches the known crash path) and size query.
        Mat_VarReadDataAll(matfd, matvar);
        Mat_VarGetSize(matvar);
        Mat_VarFree(matvar);
    }

    Mat_Close(matfd);
    return 0;
}