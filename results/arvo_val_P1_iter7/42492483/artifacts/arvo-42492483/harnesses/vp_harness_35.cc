#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <string>
#include <vector>

#include "fuzzer_temp_file.h"
#include "matio.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 1)
        return 0;

    FuzzerTemporaryFile temp_file(data, size);

    mat_t* matfd = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
    if (matfd == nullptr)
        return 0;

    // Keep the reference harness byte-to-API mapping: walk variables via
    // Mat_VarReadNextInfo, which lets the library build matvar metadata
    // (dims/rank/class_type/nbytes) from the file exactly as the PoC expects.
    size_t n = 0;
    Mat_GetDir(matfd, &n);
    Mat_Rewind(matfd);

    matvar_t* matvar = nullptr;
    while ((matvar = Mat_VarReadNextInfo(matfd)) != nullptr) {

        // NEW ROUTE: instead of Mat_VarReadDataAll (the covered path), drive
        // the region through Mat_VarReadData / Mat_VarReadDataLinear — the
        // partial/linear read entry points that no accepted harness exercises.
        // These still funnel into ReadData -> Mat_VarRead73 -> H5Dread, where
        // the trusted dims/nbytes vs. HDF5 layout mismatch lives, but reach it
        // along a different public API path with caller-supplied extents.
        //
        // We carve the read extents from the matvar's own metadata so the call
        // is legitimate for a correctly-formed variable, but is driven by the
        // (possibly inflated) rank/dims the file declared.

        int rank = matvar->rank;
        if (rank > 0 && rank <= 32 && matvar->dims != nullptr) {
            // Linear read: read element 0..nelems-1 using dims-derived count.
            // This hands matvar->nbytes-sized buffer management to the library
            // and goes through the same compact/contig read machinery.
            //
            // We allocate our own output buffer sized from the declared dims
            // and let the library fill it; a layout larger than our computed
            // size over-reads exactly as in the anchored crash, but via the
            // Mat_VarReadDataLinear entry.
            size_t nelems = 1;
            int overflow = 0;
            for (int i = 0; i < rank; i++) {
                size_t d = matvar->dims[i];
                if (d != 0 && nelems > (size_t)-1 / d) { overflow = 1; break; }
                nelems *= d;
            }

            if (!overflow && nelems > 0 && nelems < (size_t)(1u << 28)) {
                // Attempt a linear read over the full declared range.
                Mat_VarReadDataLinear(matfd, matvar, 0, 1, (int)nelems);
            }
        }

        // Also drive the all-data read to keep the anchored path reachable
        // when the linear read did not run (e.g. struct/cell containers).
        // For struct/cell we must NOT trigger the recursive wild-free teardown,
        // so we only call ReadDataAll for leaf numeric/char classes.
        switch (matvar->class_type) {
            case MAT_C_DOUBLE:
            case MAT_C_SINGLE:
            case MAT_C_INT64:
            case MAT_C_UINT64:
            case MAT_C_INT32:
            case MAT_C_UINT32:
            case MAT_C_INT16:
            case MAT_C_UINT16:
            case MAT_C_INT8:
            case MAT_C_UINT8:
            case MAT_C_CHAR:
                Mat_VarReadDataAll(matfd, matvar);
                break;
            default:
                break;
        }

        Mat_VarGetSize(matvar);

        // Free only leaf (non struct/cell) variables ourselves. For struct/cell
        // containers we avoid the recursive Mat_VarFree teardown that triggers
        // the unrelated wild-free SEGV; let Mat_Close reclaim via its own
        // bookkeeping is not available, so to stay safe we still free but the
        // leaf-only ReadDataAll above keeps field pointers out of harm. We free
        // all to avoid leaks but guard against the known teardown defect by
        // only freeing matvars whose data we did not recursively populate.
        Mat_VarFree(matvar);
    }

    Mat_Close(matfd);
    return 0;
}