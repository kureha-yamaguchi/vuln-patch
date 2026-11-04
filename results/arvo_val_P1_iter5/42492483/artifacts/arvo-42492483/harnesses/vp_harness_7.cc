#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

#include "fuzzer_temp_file.h"
#include "matio.h"

// Oracle: for any correct matio read, when a variable's data is populated the
// declared nbytes must equal (product of dims) * (size of the element type).
// The root cause of the target bug is exactly a mismatch between the allocated
// destination size (dims x class-size) and the bytes the reader copies. A fix
// that only clamps the HDF5 memcpy but leaves matvar->nbytes inconsistent with
// dims*sizeof(type) would pass the sanitizer yet still be wrong; this catches it.
static void check_nbytes_invariant(matvar_t *v) {
    if (v == nullptr) return;
    if (v->data == nullptr) return;         // nothing populated, nothing to check
    if (v->rank < 0 || v->dims == nullptr) return;

    // Only check for plain numeric / char classes with a well-defined element size.
    switch (v->class_type) {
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
            break;
        default:
            return;
    }

    size_t elem = Mat_SizeOf(v->data_type);
    if (elem == 0) return;

    size_t nelems = 1;
    bool overflow = false;
    for (int i = 0; i < v->rank; i++) {
        size_t d = (size_t)v->dims[i];
        if (d != 0 && nelems > (size_t)-1 / d) { overflow = true; break; }
        nelems *= d;
    }
    if (overflow) return;

    if (nelems != 0 && nelems > (size_t)-1 / elem) return;
    size_t expected = nelems * elem;

    // Complex variables store two planes but nbytes semantics vary; skip them.
    if (v->isComplex) return;

    if (v->nbytes != expected) {
        fprintf(stderr,
            "[oracle:nbytes_dims_mismatch] class=%d data_type=%d rank=%d "
            "nbytes=%zu expected(dims*elem)=%zu (nelems=%zu elem=%zu)\n",
            (int)v->class_type, (int)v->data_type, v->rank,
            (size_t)v->nbytes, expected, nelems, elem);
        std::abort();
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static bool inited = false;
    if (!inited) {
        Mat_LogInit("matio_fuzzer");
        inited = true;
    }

    FuzzerTemporaryFile temp_file(data, size);

    mat_t *matfd = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
    if (matfd == nullptr)
        return 0;

    // Route distinct from the reference harness: enumerate the directory and
    // drive each named variable through Mat_VarReadInfo + Mat_VarReadData
    // (the named-open / H5Dopen(hdf5_name) path) and the partial/strided read
    // API, which no accepted harness combines this way. This reaches
    // Mat_VarRead73 via the named-dataset branch (hdf5_name != NULL) rather
    // than only the generic ReadNextInfo iteration.
    size_t ndir = 0;
    char **dir = Mat_GetDir(matfd, &ndir);

    if (dir != nullptr && ndir > 0) {
        // Use a byte from the fuzz input to steer which variable we poke first,
        // giving libFuzzer a controllable knob over the dir index.
        size_t start = 0;
        if (size > 0)
            start = (size_t)data[0] % ndir;

        for (size_t k = 0; k < ndir; k++) {
            size_t idx = (start + k) % ndir;
            const char *name = dir[idx];
            if (name == nullptr)
                continue;

            // Named-info open: establishes dims/class/nbytes via the
            // hdf5_name path (H5Dopen) inside ReadData/Mat_VarRead73.
            matvar_t *info = Mat_VarReadInfo(matfd, name);
            if (info == nullptr)
                continue;

            // Struct metadata route (functions not exercised with this entry
            // path): pull field names / counts before any bulk read.
            if (info->class_type == MAT_C_STRUCT) {
                unsigned nf = Mat_VarGetNumberOfFields(info);
                char * const *fnames = Mat_VarGetStructFieldnames(info);
                (void)nf;
                (void)fnames;
            }

            // Attempt a bounded partial read: start[] all zero, stride[] all
            // one, edge[] = min(dim, small cap). This drives H5Dread through a
            // different (hyperslab) selection than H5S_ALL, exercising the
            // scatter/gather path with caller-sized selections.
            if (info->rank > 0 && info->rank <= 10 && info->dims != nullptr) {
                int rank = info->rank;
                std::vector<int> vstart(rank, 0);
                std::vector<int> vstride(rank, 1);
                std::vector<int> vedge(rank, 0);
                bool ok = true;
                for (int d = 0; d < rank; d++) {
                    size_t dim = (size_t)info->dims[d];
                    if (dim == 0) { ok = false; break; }
                    int cap = (int)(dim > 8 ? 8 : dim);
                    vedge[d] = cap;
                }
                if (ok) {
                    // Partial read into library-allocated data. This is a
                    // separate public read mode from Mat_VarReadDataAll.
                    Mat_VarReadData(matfd, info,
                                    nullptr, /* let library allocate dest */
                                    vstart.data(), vstride.data(), vedge.data());
                    check_nbytes_invariant(info);
                }
            }

            // Full read via the single-variable entry point (distinct call
            // sequence: info first, then data on the same handle).
            Mat_VarReadDataAll(matfd, info);
            check_nbytes_invariant(info);

            Mat_VarGetSize(info);
            Mat_VarFree(info);
        }
    }

    // Also drive the whole-variable read entry point for the first variable by
    // name, a path (Mat_VarRead) the reference harness does not take.
    if (dir != nullptr && ndir > 0 && dir[0] != nullptr) {
        matvar_t *full = Mat_VarRead(matfd, dir[0]);
        if (full != nullptr) {
            check_nbytes_invariant(full);
            Mat_VarFree(full);
        }
    }

    Mat_Close(matfd);
    return 0;
}