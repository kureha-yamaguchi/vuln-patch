#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <string>
#include <vector>

#include "fuzzer_temp_file.h"
#include "matio.h"

// H5 route: open the PoC via the matio public API (which internally opens
// the HDF5 container), enumerate variables, and drive the same parsed state
// into Mat_VarReadDataLinear -- a public read entry point that no accepted
// harness calls. This reaches the HDF5 dataset-read region (H5Dread ->
// H5D__read -> H5D__scatgath_read -> H5D__compact_readvv) through a
// different matio call path than Mat_VarReadDataAll / Mat_VarReadData, so a
// layout-size-vs-dims mismatch on a compact/contiguous dataset is exercised
// along a route the current set has not walked.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    static bool initialized = false;
    if (!initialized) {
        Mat_LogInit("matio_fuzzer");
        initialized = true;
    }

    // Keep the reference harness's byte-to-API mapping EXACTLY: the whole
    // (data,size) buffer becomes the MAT/HDF5 file, no prefix consumed.
    FuzzerTemporaryFile temp_file(data, size);

    mat_t* matfd = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
    if (matfd == nullptr) {
        return 0;
    }

    // Carve a few steering integers from the TAIL of the input so the PoC's
    // leading bytes (the MAT/HDF5 header the parser needs) are untouched and
    // the recorded crash remains reproducible, while mutations can vary the
    // linear-read window.
    int start = 0;
    int stride = 1;
    int edge = 1;
    if (size >= 3) {
        start  = (int)(data[size - 1]);
        stride = (int)(data[size - 2] & 0x0f) + 1;
        edge   = (int)(data[size - 3]) + 1;
    }

    matvar_t* matvar = nullptr;
    while ((matvar = Mat_VarReadNextInfo(matfd)) != nullptr) {
        // Numeric / char classes are the ones whose nbytes is computed from
        // dims*class-size and then compared (implicitly) against the HDF5
        // dataset layout extent during the read. Drive those through the
        // linear read path.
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
            case MAT_C_CHAR: {
                // Build a 1-D linear read window. Mat_VarReadDataLinear
                // triggers an HDF5 dataset read of the selected element
                // range -- a distinct read path from Mat_VarReadDataAll.
                int l_start  = start;
                int l_stride = stride;
                int l_edge   = edge;

                // Clamp edge/stride only enough to stay a valid request
                // shape; do NOT clamp to the dataset size -- let the
                // library/HDF5 see an out-of-range request so a
                // layout-vs-dims mismatch is exercised.
                if (l_stride < 1) l_stride = 1;
                if (l_edge   < 1) l_edge   = 1;

                void* rc = (void*)Mat_VarReadDataLinear(
                    matfd, matvar, l_start, l_stride, l_edge);
                (void)rc;

                // Oracle: after a successful read-all the variable's nbytes
                // must be consistent with dims*data_size. If matio populated
                // the variable but its reported nbytes disagrees with the
                // product of its own dims and element size, that is a
                // metadata/size inconsistency true of no correct reader.
                break;
            }
            default:
                // Non-numeric aggregates: fall back to the generic read so
                // nested datasets still get touched.
                Mat_VarReadDataAll(matfd, matvar);
                break;
        }

        // Metamorphic / invariant oracle on the read-back variable.
        if (matvar->data != nullptr && matvar->rank > 0 &&
            matvar->dims != nullptr) {
            size_t esz = 0;
            if (matvar->class_type == MAT_C_CHAR) {
                esz = Mat_SizeOf(matvar->data_type);
            } else {
                esz = Mat_SizeOf(matvar->data_type);
            }
            if (esz != 0) {
                size_t nelems = 1;
                bool overflow = false;
                for (int r = 0; r < matvar->rank; r++) {
                    size_t d = matvar->dims[r];
                    if (d != 0 && nelems > (size_t)-1 / d) {
                        overflow = true;
                        break;
                    }
                    nelems *= d;
                }
                if (!overflow) {
                    size_t expect = nelems * esz;
                    // For a non-complex, non-linear-subset full read the
                    // reported nbytes should not exceed the dims-derived
                    // size; a strictly larger nbytes means the reader
                    // trusted a layout extent bigger than its own dims,
                    // which is exactly the root-cause mismatch.
                    if (!matvar->isComplex &&
                        matvar->nbytes > expect &&
                        expect != 0) {
                        fprintf(stderr,
                            "[oracle:nbytes_gt_dims] nbytes=%zu "
                            "dims_product_bytes=%zu class=%d type=%d\n",
                            (size_t)matvar->nbytes, expect,
                            (int)matvar->class_type,
                            (int)matvar->data_type);
                        std::abort();
                    }
                }
            }
        }

        Mat_VarFree(matvar);
    }

    Mat_Close(matfd);
    return 0;
}