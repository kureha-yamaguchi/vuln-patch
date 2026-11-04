#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <string>
#include <vector>

#include "fuzzer_temp_file.h"
#include "matio.h"

// H4: reach the static ReadData() route in mat.c (caller of Mat_VarRead73)
// via the public Mat_VarReadInfo + Mat_VarReadDataAll / Mat_VarRead entry
// points, rather than the generic Mat_VarReadNextInfo loop of the reference
// harness. This drives the same v7.3 numeric dataset bytes into the
// dims-vs-layout mismatch through a different public call sequence.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 8)
        return 0;

    // The PoC already carries the fixed MAT v7.3 / HDF5 magic in its first
    // bytes; we keep the reference harness's bytes->file mapping verbatim so
    // the recorded PoC remains a valid seed, and let the fuzzer own the
    // dims attribute / dataset layout extent inside the file.
    FuzzerTemporaryFile temp_file(data, size);

    mat_t* matfd = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
    if (matfd == nullptr)
        return 0;

    // Use a carved selector byte to vary which public read route we take,
    // so libFuzzer explores several callers of ReadData/Mat_VarRead73.
    const uint8_t selector = data[0];

    // First: enumerate directory then read variables BY NAME through
    // Mat_VarReadInfo (which populates matvar->internal from HDF5) followed
    // by Mat_VarReadDataAll / Mat_VarRead -> ReadData -> Mat_VarRead73.
    size_t ndir = 0;
    char** dir = Mat_GetDir(matfd, &ndir);
    if (dir != nullptr && ndir > 0) {
        for (size_t i = 0; i < ndir; i++) {
            if (dir[i] == nullptr)
                continue;

            // Route A: read metadata only, then force the data read via the
            // name-based public entry Mat_VarRead -> ReadData.
            matvar_t* info = Mat_VarReadInfo(matfd, dir[i]);
            if (info != nullptr) {
                // Inspect struct-ness so we also walk reference/field paths
                // indirectly through VarReadDataAll.
                Mat_VarGetNumberOfFields(info);
                Mat_VarReadDataAll(matfd, info);
                Mat_VarGetSize(info);
                Mat_VarFree(info);
            }

            // Route B: single-call name-based read, exercising ReadData from
            // Mat_VarRead's path independently.
            if (selector & 0x01) {
                matvar_t* v = Mat_VarRead(matfd, dir[i]);
                if (v != nullptr) {
                    Mat_VarGetSize(v);
                    Mat_VarFree(v);
                }
            }
        }
    }

    // Second: the sequential-info route, but driving the data read through
    // Mat_VarReadData with a library-allocated destination (triggers the
    // same ReadData -> Mat_VarRead73 numeric branch for complete coverage).
    Mat_Rewind(matfd);
    matvar_t* matvar = nullptr;
    while ((matvar = Mat_VarReadNextInfo(matfd)) != nullptr) {
        if (selector & 0x02) {
            // Mat_VarReadData needs caller-owned storage sized for the
            // declared dims/class. Compute from matvar's declared extent;
            // this mirrors what the library trusts and lets any layout
            // mismatch surface on the read.
            size_t nelems = 1;
            if (matvar->rank > 0 && matvar->dims != nullptr) {
                for (int d = 0; d < matvar->rank; d++)
                    nelems *= (matvar->dims[d] ? matvar->dims[d] : 1);
            }
            size_t esize = Mat_SizeOf(matvar->data_type);
            if (esize == 0)
                esize = 1;
            size_t nbytes = nelems * esize;
            if (nbytes > 0 && nbytes < (size_t)64 * 1024 * 1024) {
                void* buf = malloc(nbytes);
                if (buf != nullptr) {
                    int start = 0, stride = 1, edge = (int)nelems;
                    Mat_VarReadData(matfd, matvar, buf, &start, &stride, &edge);
                    free(buf);
                }
            }
        } else {
            Mat_VarReadDataAll(matfd, matvar);
        }
        Mat_VarGetSize(matvar);
        Mat_VarFree(matvar);
    }

    Mat_Close(matfd);
    return 0;
}