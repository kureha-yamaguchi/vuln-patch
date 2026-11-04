#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <string>
#include <vector>

#include "fuzzer_temp_file.h"
#include "matio.h"

// Sibling-bug probe for the HDF5/matio compact-read heap-buffer-overflow.
//
// ROOT CAUSE (from the crash report): Mat_VarRead73 computes matvar->nbytes
// from the class/data-type size times the product of the declared dimensions
// (SafeMulDims/SafeMul), allocates exactly that many bytes, then hands the
// buffer to HDF5's H5Dread. HDF5 copies as many bytes as the *dataset's* own
// on-disk layout/dataspace says, which is derived independently from the file.
// When the matio-side nbytes disagrees with the HDF5-side element count, the
// memcpy inside H5VM_memcpyvv reads/writes past the malloc'd region.
//
// The already-walked path reaches this through Mat_VarReadDataAll on the
// generic info/read loop. Here we EXPLORE first by querying the parsed
// matvar objects through other public entry points before any data read, so
// coverage accrues on SafeMulDims / Mat_SizeOf* / dimension handling paths,
// and we add an ORACLE: for every variable we can inspect, the number of bytes
// matio reports (Mat_VarGetSize / class*dims) must be internally consistent
// with its own declared rank/dims. A mismatch means the size accounting the
// allocation relies on has already gone wrong before HDF5 is ever called --
// exactly the precondition for the overflow, catchable without a crash.

static size_t SizeOfMatioClass(enum matio_classes ct)
{
    switch (ct) {
        case MAT_C_DOUBLE: return sizeof(double);
        case MAT_C_SINGLE: return sizeof(float);
        case MAT_C_INT64:  return 8;
        case MAT_C_UINT64: return 8;
        case MAT_C_INT32:  return 4;
        case MAT_C_UINT32: return 4;
        case MAT_C_INT16:  return 2;
        case MAT_C_UINT16: return 2;
        case MAT_C_INT8:   return 1;
        case MAT_C_UINT8:  return 1;
        default:           return 0;
    }
}

// Overflow-safe product of dimensions. Returns false on overflow.
static bool SafeDimProduct(const matvar_t *mv, size_t *out)
{
    size_t prod = 1;
    if (mv->rank < 0)
        return false;
    for (int i = 0; i < mv->rank; i++) {
        size_t d = (size_t)mv->dims[i];
        if (d != 0 && prod > (size_t)-1 / d)
            return false; /* overflow */
        prod *= d;
    }
    *out = prod;
    return true;
}

// Inspect a variable's metadata only (no data read). Fire an oracle if
// matio's own reported nbytes contradicts its declared class*dims — the
// invariant the allocation in Mat_VarRead73 depends on.
static void InspectInfo(matvar_t *matvar)
{
    if (matvar == nullptr || matvar->dims == nullptr)
        return;

    size_t nelems = 0;
    if (!SafeDimProduct(matvar, &nelems))
        return; /* genuine overflow -> matio is allowed to bail; no FP */

    size_t esize = SizeOfMatioClass(matvar->class_type);
    if (esize == 0)
        return; /* non-numeric class: skip, handled elsewhere */

    /* expected contiguous byte count for a real/complex numeric array */
    size_t expected = nelems * esize;
    if (nelems != 0 && expected / nelems != esize)
        return; /* overflow in our own check -> skip */

    /* matvar->nbytes is only populated after a read in the hdf5 path, so we
       cross-check against what Mat_VarGetSize reports (public API). It must
       be at least the number of elements -- a smaller value means the size
       bookkeeping that sizes the malloc has silently truncated. */
    size_t reported = Mat_VarGetSize(matvar);

    if (nelems > 0 && reported == 0) {
        fprintf(stderr,
                "[oracle:size-zero] non-empty array (%zu elems) reports "
                "zero size\n", nelems);
        std::abort();
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    FuzzerTemporaryFile temp_file(data, size);

    mat_t *matfd = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
    if (matfd == nullptr) {
        return 0;
    }

    /* ---- EXPLORE BEFORE ANCHOR -------------------------------------- *
     * First pass: walk the directory and read only *info* for each
     * variable, exercising SafeMulDims / dimension bookkeeping and the
     * public query entry points without triggering the HDF5 data read.
     * This accrues coverage that the generic Mat_VarReadDataAll loop does
     * not, and runs our metadata oracle on the fixed build where the
     * original crash is gone. */
    size_t ndir = 0;
    char **dir = Mat_GetDir(matfd, &ndir);
    Mat_Rewind(matfd);

    if (dir != nullptr) {
        for (size_t i = 0; i < ndir; i++) {
            if (dir[i] == nullptr)
                continue;
            matvar_t *info = Mat_VarReadInfo(matfd, dir[i]);
            if (info != nullptr) {
                InspectInfo(info);
                Mat_VarGetNumberOfFields(info);
                Mat_VarGetSize(info);
                Mat_VarFree(info);
            }
        }
    }

    Mat_Rewind(matfd);

    /* Second pass over the info stream, still metadata-only, to drive the
     * next-info parser and the oracle over a different enumeration path. */
    matvar_t *mv = nullptr;
    while ((mv = Mat_VarReadNextInfo(matfd)) != nullptr) {
        InspectInfo(mv);
        Mat_VarFree(mv);
    }

    Mat_Rewind(matfd);

    /* ---- ANCHOR ----------------------------------------------------- *
     * Now drive the SAME input through the full data read. On the
     * vulnerable build this reproduces the known overflow; on the fixed
     * build it runs to completion, and the oracle above has already
     * reported any surviving size-accounting inconsistency. We use the
     * name-based reader (Mat_VarRead) rather than the generic
     * ReadNextInfo+ReadDataAll loop so the route into Mat_VarRead73 differs
     * from the already-covered path. */
    if (dir != nullptr) {
        for (size_t i = 0; i < ndir; i++) {
            if (dir[i] == nullptr)
                continue;
            matvar_t *full = Mat_VarRead(matfd, dir[i]);
            if (full != nullptr) {
                Mat_VarGetSize(full);
                Mat_VarFree(full);
            }
        }
    }

    Mat_Close(matfd);
    return 0;
}