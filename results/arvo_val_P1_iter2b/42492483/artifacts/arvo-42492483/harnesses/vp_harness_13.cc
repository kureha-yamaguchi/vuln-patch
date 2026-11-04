#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <string>
#include <vector>

#include "fuzzer_temp_file.h"
#include "matio.h"

// This harness opens a NEW route into the H5Dread / H5D__contig_read region
// that caused the heap-buffer-overflow in Mat_VarRead73.
//
// The accepted harnesses reach Mat_VarRead73 through Mat_VarReadDataAll
// (-> ReadData -> Mat_VarRead73 with H5S_ALL/H5S_ALL whole-dataset reads).
//
// Here we instead drive the same parsed state through:
//   Mat_VarReadNextInfo  (parse header only)
//   Mat_VarReadDataLinear (start/stride/edge subset read)   <-- new entry point
//   Mat_VarReadData       (hyperslab read)                  <-- new entry point
// which exercise different nelems/nbytes computations before the underlying
// HDF5 read. The same root cause (nbytes derived from on-disk dims that are
// not validated against the actual dataset layout copied by H5O_layout_copy)
// is reached along a path the fix may not have hardened.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    FuzzerTemporaryFile temp_file(data, size);

    mat_t *matfd = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
    if (matfd == nullptr) {
        return 0;
    }

    // Derive subset-read parameters from the trailing bytes of the input so
    // that mutations of the PoC explore different start/stride/edge regions.
    // Keep them small/bounded; the library validates them against dims, and a
    // mismatch between requested extent and actual layout is exactly the kind
    // of sibling path we want to exercise.
    size_t seed = 0;
    if (size >= sizeof(size_t)) {
        memcpy(&seed, data + size - sizeof(size_t), sizeof(size_t));
    } else {
        for (size_t i = 0; i < size; ++i)
            seed = (seed << 8) | data[i];
    }

    matvar_t *matvar = nullptr;
    while ((matvar = Mat_VarReadNextInfo(matfd)) != nullptr) {
        int rank = matvar->rank;
        if (rank > 0 && rank <= 32 && matvar->dims != nullptr) {
            // Build a linear read window (start / stride / edge).
            std::vector<int> start(rank);
            std::vector<int> stride(rank);
            std::vector<int> edge(rank);

            for (int i = 0; i < rank; ++i) {
                size_t dim = matvar->dims[i];
                // vary parameters by seed + dimension index
                size_t s = (seed + (size_t)i) % (dim ? dim : 1);
                start[i]  = (int)s;
                stride[i] = 1 + (int)((seed >> (i & 7)) & 1); // 1 or 2
                size_t remaining = dim > s ? (dim - s) : 0;
                size_t e = remaining ? (remaining / (size_t)stride[i]) : 0;
                if (e == 0) e = remaining ? 1 : 0;
                edge[i] = (int)e;
            }

            // New route #1: linear subset read.
            // This drives the parsed matvar through Mat_VarReadDataLinear,
            // which computes its own element counts/offsets before the HDF5
            // read into the region of interest.
            Mat_VarReadDataLinear(matfd, matvar, &start[0], &stride[0], &edge[0]);

            // New route #2: hyperslab read via Mat_VarReadData, a different
            // public entry point than Mat_VarReadDataAll used elsewhere.
            // Reuse the derived window so the read extent can disagree with
            // the on-disk layout the same way the root-cause path does.
            Mat_VarReadData(matfd, matvar, &start[0], &stride[0], &edge[0]);
        }

        // Finally, a whole-variable read to anchor against the original crash
        // path on the vulnerable build, and to exercise the fixed build fully.
        Mat_VarReadDataAll(matfd, matvar);

        Mat_VarGetSize(matvar);
        Mat_VarFree(matvar);
    }

    Mat_Close(matfd);
    return 0;
}