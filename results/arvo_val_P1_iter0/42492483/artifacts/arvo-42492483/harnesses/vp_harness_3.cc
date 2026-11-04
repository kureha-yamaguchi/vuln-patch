#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

#include "fuzzer_temp_file.h"
#include "matio.h"

// Sibling-bug harness for the HDF5/matio heap-buffer-overflow originating in
// Mat_VarRead73 -> H5Dread -> ... -> memcpy.
//
// Root cause: matvar->nbytes (the malloc size, computed by matio from the
// variable's class/dims via SafeMulDims/SafeMul) is trusted to agree with the
// amount of data HDF5 actually copies out of the dataset. When the on-disk
// HDF5 layout describes a different (larger) element/selection size than
// matio's own computed nbytes, H5Dread/H5VM_memcpyvv copy past the end of
// matvar->data.
//
// The already-covered path drives this via the generic
// Mat_VarReadNextInfo + Mat_VarReadDataAll loop. Here we diverge:
//   * We enumerate variables through Mat_GetDir and read each one BY NAME
//     with Mat_VarRead (route-in ReadData -> Mat_VarRead73), a distinct entry
//     path into the vulnerable region with a different call stack.
//   * We also exercise Mat_VarReadInfo + Mat_VarReadDataAll per-name, and
//     Mat_VarReadData with an explicit full-slab selection, which reaches the
//     same scatter/gather machinery via a different selection path.
//   * We add a metamorphic / consistency oracle: for any variable that matio
//     successfully reads, the reported nbytes must equal the product of its
//     element size and the product of its dims (the very relation whose
//     violation underlies the overflow). Any correctly behaving matio build
//     maintains this; a build that silently truncates/mismatches instead of
//     overflowing would be caught here.

static size_t ElemSize(const matvar_t *v)
{
    // Mirror matio's notion of per-element size for the numeric/char classes
    // that flow through the crashing path. We only use this for a consistency
    // oracle on values matio itself produced, so it is a check, not a reimpl
    // of the parse.
    switch (v->class_type) {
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
        default: return 0; // unknown / don't check
    }
}

static void CheckConsistency(const matvar_t *v)
{
    if (v == nullptr || v->data == nullptr)
        return;

    size_t esz = ElemSize(v);
    if (esz == 0)
        return;
    if (v->rank <= 0 || v->dims == nullptr)
        return;

    // Compute product of dims with overflow guard.
    size_t nelems = 1;
    for (int i = 0; i < v->rank; i++) {
        size_t d = (size_t)v->dims[i];
        if (d != 0 && nelems > (size_t)-1 / d) {
            // Overflow in our own computation: cannot make a sound claim.
            return;
        }
        nelems *= d;
    }

    if (nelems != 0 && esz > (size_t)-1 / nelems) {
        return; // would overflow our own expectation; skip.
    }
    size_t expected = nelems * esz;
    if (v->isComplex) {
        if (expected > (size_t)-1 / 2) return;
        expected *= 2;
    }

    // For a correct implementation the allocation that backs v->data (nbytes)
    // must be large enough to hold exactly the described element data. If
    // matio ever reports an nbytes SMALLER than the described content while
    // still handing back a non-NULL data buffer, that is precisely the
    // mismatch that lets HDF5's memcpy run off the end -- a silent form of
    // the reported bug.
    if (v->nbytes < expected) {
        fprintf(stderr,
                "[oracle:nbytes_lt_described] class=%d rank=%d nbytes=%zu "
                "expected>=%zu (nelems=%zu esz=%zu complex=%d)\n",
                (int)v->class_type, (int)v->rank, (size_t)v->nbytes,
                expected, nelems, esz, (int)v->isComplex);
        std::abort();
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    // Keep the PoC's bytes-to-API mapping: raw bytes -> temp file -> Mat_Open.
    FuzzerTemporaryFile temp_file(data, size);

    mat_t *matfd = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
    if (matfd == nullptr)
        return 0;

    // Enumerate variable names; this populates the directory and is the
    // natural precursor to the by-name read path (ReadData route-in).
    size_t n = 0;
    char **dir = Mat_GetDir(matfd, &n);

    // Path A: read each variable fully BY NAME via Mat_VarRead.
    // Internally: Mat_VarRead -> ReadData -> Mat_VarRead73 (distinct from the
    // Mat_VarReadNextInfo/Mat_VarReadDataAll stack the first harness walked).
    if (dir != nullptr) {
        for (size_t i = 0; i < n; i++) {
            if (dir[i] == nullptr)
                continue;

            Mat_Rewind(matfd);
            matvar_t *v = Mat_VarRead(matfd, dir[i]);
            if (v != nullptr) {
                CheckConsistency(v);
                Mat_VarGetSize(v);
                Mat_VarFree(v);
            }
        }
    }

    // Path B: read info by name, then force full data load via
    // Mat_VarReadDataAll, then additionally via an explicit full-slab
    // selection with Mat_VarReadData. These drive the same scatter/gather
    // read machinery through different selection setups.
    if (dir != nullptr) {
        for (size_t i = 0; i < n; i++) {
            if (dir[i] == nullptr)
                continue;

            Mat_Rewind(matfd);
            matvar_t *info = Mat_VarReadInfo(matfd, dir[i]);
            if (info == nullptr)
                continue;

            // Full read via the "all" path.
            Mat_VarReadDataAll(matfd, info);
            CheckConsistency(info);

            // Also attempt an explicit linear sub-read of the first elements,
            // reaching the hyperslab selection path into H5Dread. Guard with
            // sane bounds derived from the info the library gave us.
            if (info->rank > 0 && info->dims != nullptr) {
                size_t total = 1;
                bool ok = true;
                for (int r = 0; r < info->rank; r++) {
                    size_t d = (size_t)info->dims[r];
                    if (d != 0 && total > (size_t)-1 / d) { ok = false; break; }
                    total *= d;
                }
                if (ok && total > 0) {
                    size_t want = total < 16 ? total : 16;
                    int start = 0;
                    int stride = 1;
                    int edge = (int)want;
                    // Allocate a destination buffer sized by the library's own
                    // element size, matching how a caller would.
                    size_t esz = ElemSize(info);
                    if (esz == 0) esz = info->data_size ? info->data_size : 1;
                    size_t bufsz = want * esz * (info->isComplex ? 2 : 1);
                    if (bufsz > 0 && bufsz < (1u << 24)) {
                        void *buf = malloc(bufsz);
                        if (buf != nullptr) {
                            // Mat_VarReadData expects int* start/stride/edge
                            // arrays of length rank for the linear form; use a
                            // single-dim linear read against the flattened view.
                            // For rank==1 this is well defined; for higher rank
                            // we still provide rank-length arrays.
                            std::vector<int> vstart(info->rank, 0);
                            std::vector<int> vstride(info->rank, 1);
                            std::vector<int> vedge(info->rank, 1);
                            vstart[0] = start;
                            vstride[0] = stride;
                            vedge[0] = edge;
                            (void)Mat_VarReadData(matfd, info,
                                                  buf,
                                                  vstart.data(),
                                                  vstride.data(),
                                                  vedge.data());
                            free(buf);
                        }
                    }
                }
            }

            Mat_VarGetSize(info);
            Mat_VarFree(info);
        }
    }

    Mat_Close(matfd);
    return 0;
}