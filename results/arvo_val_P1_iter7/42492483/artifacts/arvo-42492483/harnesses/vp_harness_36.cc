#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <string>
#include <vector>

#include "fuzzer_temp_file.h"
#include "matio.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    // Keep the reference harness's byte-to-API mapping EXACTLY: the raw
    // (data,size) bytes become the on-disk MAT file, opened read-only.
    FuzzerTemporaryFile temp_file(data, size);

    mat_t* matfd = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
    if (matfd == nullptr) {
        return 0;
    }

    // Prime the directory the same way the reference harness does.
    size_t ndir = 0;
    Mat_GetDir(matfd, &ndir);
    Mat_Rewind(matfd);

    // NEW ROUTE: drive each variable's data through Mat_VarReadData, a public
    // entry point that no accepted harness calls. Mat_VarReadData -> ReadData
    // -> Mat_VarRead73 -> H5Dread -> H5D__contig_read/H5D__compact_readvv, the
    // exact region whose trusted-dims assumption this set probes. We pass a
    // start/stride/edge computed from the variable's own declared dims, so the
    // library mallocs matvar->nbytes from those dims and then reads the real
    // HDF5 layout into it -- the same undersized-buffer-vs-layout mismatch.
    //
    // Crucially we DO NOT call Mat_VarFree on these objects: the Mat_VarFree
    // teardown path on half-initialised / corrupt matvars is a separate,
    // unrelated cleanup defect. Leaking them inside the harness keeps the
    // crash signal confined to the HDF5 read region. Mat_Close reclaims the
    // backing file handle.
    matvar_t* matvar = nullptr;
    while ((matvar = Mat_VarReadNextInfo(matfd)) != nullptr) {
        int rank = matvar->rank;
        if (rank > 0 && rank <= 32 && matvar->dims != nullptr) {
            // Build start/stride/edge spanning the full declared extent.
            std::vector<int> start(rank);
            std::vector<int> stride(rank);
            std::vector<int> edge(rank);
            for (int i = 0; i < rank; i++) {
                start[i] = 0;
                stride[i] = 1;
                size_t d = matvar->dims[i];
                // Clamp the per-dim extent only to keep the API from rejecting
                // it outright; do NOT otherwise massage dims -- the point is to
                // let the declared dims drive the buffer allocation.
                if (d > (size_t)0x7fffffff) d = 0x7fffffff;
                edge[i] = (int)d;
            }
            // Public hyperslab read: ReadData -> Mat_VarRead73 -> H5Dread.
            Mat_VarReadData(matfd, matvar, matvar->data,
                            start.data(), stride.data(), edge.data());
        }
        // Intentionally leak matvar (see above): avoid the unrelated
        // Mat_VarFree teardown crash so the signal stays in the read region.
    }

    Mat_Close(matfd);
    return 0;
}