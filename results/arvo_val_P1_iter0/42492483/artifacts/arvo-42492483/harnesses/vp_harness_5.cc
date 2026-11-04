#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

#include "fuzzer_temp_file.h"
#include "matio.h"

// Sibling-bug harness for the HDF5/matio heap-buffer-overflow originally seen in
// Mat_VarRead73 -> H5Dread -> ... -> memcpy.
//
// Root cause: Mat_VarRead73 sizes matvar->data from the *declared* dimensions
// (SafeMulDims/SafeMul over matvar->dims) and then asks HDF5 to read the dataset
// into that buffer. If the on-disk HDF5 dataset layout (allocated via
// H5O_layout_copy) describes a larger/mismatched element count than matio's own
// computed nbytes, the HDF5 read path memcpy's past matvar->data.
//
// The reference harness drives this generically through Mat_VarReadDataAll.
// Here we diverge: we route the SAME parsed state through DIFFERENT public
// entry points and call orders, and we add metamorphic oracles that assert
// invariants no sanitizer checks:
//
//   [oracle:nbytes_vs_dims]  matvar->nbytes must be consistent with the product
//                            of dims * element size that matio itself exposes
//                            via Mat_VarGetSize / Mat_SizeOf*, when data was
//                            actually materialised.
//
//   [oracle:size_idempotent] Mat_VarGetSize must be stable across repeated calls
//                            (idempotence) once the variable is read.
//
// These catch a "fix" that merely clamps the memcpy length but leaves matio's
// bookkeeping inconsistent (silent truncation / wrong-size reads).

static size_t sizeof_class(enum matio_classes ct) {
    switch (ct) {
        case MAT_C_DOUBLE: return sizeof(double);
        case MAT_C_SINGLE: return sizeof(float);
        case MAT_C_INT64:
        case MAT_C_UINT64: return 8;
        case MAT_C_INT32:
        case MAT_C_UINT32: return 4;
        case MAT_C_INT16:
        case MAT_C_UINT16: return 2;
        case MAT_C_INT8:
        case MAT_C_UINT8:  return 1;
        default:           return 0;
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Keep the PoC's bytes-to-API mapping identical to the reference harness:
    // raw bytes -> temp file -> Mat_Open.
    FuzzerTemporaryFile temp_file(data, size);

    mat_t *matfd = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
    if (matfd == nullptr) {
        return 0;
    }

    // Diverge from the reference harness: instead of only streaming with
    // Mat_VarReadNextInfo + Mat_VarReadDataAll, we also exercise the
    // directory-driven read path (Mat_GetDir + Mat_VarRead), which reaches
    // ReadData() -> Mat_VarRead73 along a different entry route, and we mix
    // info-only reads with full reads to vary the call order into the HDF5
    // layout-sized buffer.

    size_t ndir = 0;
    char **dir = Mat_GetDir(matfd, &ndir);

    if (dir != nullptr && ndir > 0) {
        for (size_t i = 0; i < ndir; i++) {
            if (dir[i] == nullptr)
                continue;

            // Route-in #1: read info first, then force a data read via the
            // separate ReadDataAll path. This exercises Mat_VarRead73 through
            // the ReadData() internal route (named route-in in the call graph).
            matvar_t *info = Mat_VarReadInfo(matfd, dir[i]);
            if (info != nullptr) {
                // Capture matio's own pre-read bookkeeping.
                size_t pre_nbytes = info->nbytes;

                // Force the deep HDF5 read path.
                Mat_VarReadDataAll(matfd, info);

                // Oracle: if data was actually materialised, the reported
                // nbytes must equal dims-product * element size as computed
                // independently from the class/data type that matio exposes.
                if (info->data != nullptr && info->rank > 0 && info->dims != nullptr) {
                    size_t elem = sizeof_class(info->class_type);
                    if (elem == 0 && info->class_type == MAT_C_CHAR) {
                        elem = Mat_SizeOf(info->data_type);
                    }
                    if (elem != 0) {
                        size_t nelems = 1;
                        bool overflow = false;
                        for (int r = 0; r < info->rank; r++) {
                            size_t d = (size_t)info->dims[r];
                            if (d != 0 && nelems > (size_t)-1 / d) {
                                overflow = true;
                                break;
                            }
                            nelems *= d;
                        }
                        if (!overflow && nelems != 0 &&
                            elem != 0 && nelems <= (size_t)-1 / elem) {
                            size_t expect = nelems * elem;
                            // Complex data stores two planes; nbytes may be 2x.
                            size_t expect_cx = 0;
                            if (expect <= (size_t)-1 / 2)
                                expect_cx = expect * 2;
                            if (info->nbytes != expect &&
                                !(info->isComplex && expect_cx != 0 &&
                                  info->nbytes == expect_cx)) {
                                fprintf(stderr,
                                    "[oracle:nbytes_vs_dims] nbytes=%zu but "
                                    "dims-product*elem=%zu (complex=%d, elem=%zu, "
                                    "nelems=%zu, pre_nbytes=%zu)\n",
                                    (size_t)info->nbytes, expect,
                                    info->isComplex, elem, nelems, pre_nbytes);
                                std::abort();
                            }
                        }
                    }
                }

                // Oracle: Mat_VarGetSize must be idempotent/stable.
                size_t sz1 = Mat_VarGetSize(info);
                size_t sz2 = Mat_VarGetSize(info);
                if (sz1 != sz2) {
                    fprintf(stderr,
                        "[oracle:size_idempotent] Mat_VarGetSize unstable: "
                        "%zu != %zu\n", sz1, sz2);
                    std::abort();
                }

                Mat_VarFree(info);
            }

            // Route-in #2: the one-shot full read (Mat_VarRead) on the same
            // name. This drives ReadData() -> Mat_VarRead73 directly with a
            // freshly-opened info struct, a distinct call order into the same
            // HDF5 layout-sized buffer region.
            matvar_t *full = Mat_VarRead(matfd, dir[i]);
            if (full != nullptr) {
                Mat_VarGetSize(full);
                Mat_VarFree(full);
            }
        }
    }

    // Also keep the streaming path alive so mutated inputs that don't populate
    // a clean directory still reach Mat_VarRead73.
    Mat_Rewind(matfd);
    matvar_t *matvar = nullptr;
    while ((matvar = Mat_VarReadNextInfo(matfd)) != nullptr) {
        Mat_VarReadDataAll(matfd, matvar);
        Mat_VarGetSize(matvar);
        Mat_VarFree(matvar);
    }

    Mat_Close(matfd);
    return 0;
}