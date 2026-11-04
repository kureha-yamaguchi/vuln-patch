#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

#include "fuzzer_temp_file.h"
#include "matio.h"

// Sibling-bug harness for the HDF5/matio heap-buffer-overflow originally
// observed inside memcpy (H5VM_memcpyvv) reached from Mat_VarRead73 via
// Mat_VarReadDataAll.
//
// Root cause: Mat_VarRead73 computes matvar->nbytes from the dimensions and
// the class/data-type size (SafeMulDims + SafeMul), allocates a buffer of
// that size, and then asks HDF5 to read the dataset into it with
// H5Dread/H5DS_ALL. If the on-disk dataset's actual element layout disagrees
// with the dimensions/type matio inferred from the *info* record, HDF5 copies
// more bytes than matio allocated -> OOB.
//
// This harness drives the SAME parsed state through a DIFFERENT API-call
// sequence than the reference harness:
//   - reference: Mat_VarReadNextInfo + Mat_VarReadDataAll, in order.
//   - here: we first read ALL info records into a list WITHOUT reading data,
//     then read the data for each var by NAME via Mat_VarRead (the public
//     name-based entry), optionally in reverse / repeated order. Mat_VarRead
//     routes through ReadData -> Mat_VarRead73, a distinct route-in from
//     Mat_VarReadDataAll, so the stack to the faulting memcpy differs.
//
// It also adds a metamorphic/consistency oracle: the number of elements that
// Mat_VarGetSize + the declared dims/type imply must be internally
// consistent (nbytes == product(dims) * sizeof-element) for any correct
// implementation. A mismatch after a successful read indicates the allocation
// size and the actual data size disagreed -- the very assumption the crash
// violates -- even on builds where ASAN did not happen to fault.

static size_t elem_size_of(const matvar_t *v)
{
    // Best-effort element size; mirror matio's own sizing choices.
    size_t s = 0;
    switch (v->class_type) {
        case MAT_C_DOUBLE: s = sizeof(double); break;
        case MAT_C_SINGLE: s = sizeof(float); break;
        case MAT_C_INT64:  s = 8; break;
        case MAT_C_UINT64: s = 8; break;
        case MAT_C_INT32:  s = 4; break;
        case MAT_C_UINT32: s = 4; break;
        case MAT_C_INT16:  s = 2; break;
        case MAT_C_UINT16: s = 2; break;
        case MAT_C_INT8:   s = 1; break;
        case MAT_C_UINT8:  s = 1; break;
        default: s = 0; break; /* unknown / compound; skip oracle */
    }
    return s;
}

static void consistency_oracle(const matvar_t *v)
{
    if (v == nullptr || v->data == nullptr)
        return;
    size_t es = elem_size_of(v);
    if (es == 0)
        return; /* only check simple numeric classes */
    if (v->rank <= 0 || v->dims == nullptr)
        return;

    // product of dims, watching for overflow
    size_t nelems = 1;
    bool overflow = false;
    for (int i = 0; i < v->rank; i++) {
        size_t d = (size_t)v->dims[i];
        if (d != 0 && nelems > (size_t)-1 / d) { overflow = true; break; }
        nelems *= d;
    }
    if (overflow)
        return;

    size_t factor = v->isComplex ? 2 : 1;
    if (nelems != 0 && es != 0 && nelems > ((size_t)-1 / es) / factor)
        return; /* would overflow; nbytes computation itself suspect, skip */

    size_t expected = nelems * es * factor;

    // nbytes should equal the data actually required by the declared shape.
    if (v->nbytes != expected) {
        fprintf(stderr,
                "[oracle:nbytes_shape_mismatch] nbytes=%zu expected=%zu "
                "rank=%d class=%d complex=%d\n",
                (size_t)v->nbytes, expected, (int)v->rank,
                (int)v->class_type, (int)v->isComplex);
        std::abort();
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Same bytes-to-API mapping as the reference harness: raw file content.
    FuzzerTemporaryFile temp_file(data, size);

    mat_t *matfd = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
    if (matfd == nullptr)
        return 0;

    // Pass 1: collect info records WITHOUT reading data. This exercises the
    // info-parsing path but defers the H5Dread into a later, different call.
    std::vector<std::string> names;
    {
        Mat_Rewind(matfd);
        matvar_t *info = nullptr;
        size_t guard = 0;
        while ((info = Mat_VarReadNextInfo(matfd)) != nullptr && guard < 4096) {
            if (info->name != nullptr)
                names.push_back(std::string(info->name));
            Mat_VarFree(info);
            ++guard;
        }
    }

    // Decide ordering from the first fuzzed byte so mutations explore both
    // forward and reverse name-based reads, plus repeated re-reads.
    uint8_t mode = (size > 0) ? data[0] : 0;
    bool reverse = (mode & 1) != 0;
    bool reread  = (mode & 2) != 0;

    // Pass 2: read each variable's data by NAME through Mat_VarRead, a
    // different route-in (ReadData -> Mat_VarRead73) than Mat_VarReadDataAll.
    size_t count = names.size();
    for (size_t k = 0; k < count; k++) {
        size_t idx = reverse ? (count - 1 - k) : k;
        const char *nm = names[idx].c_str();

        matvar_t *v = Mat_VarRead(matfd, nm);
        if (v != nullptr) {
            Mat_VarGetSize(v);
            consistency_oracle(v);
            Mat_VarFree(v);
        }

        if (reread) {
            matvar_t *v2 = Mat_VarRead(matfd, nm);
            if (v2 != nullptr) {
                consistency_oracle(v2);
                Mat_VarFree(v2);
            }
        }
    }

    // Also drive the read-info-only variant via Mat_VarReadInfo by name,
    // then promote to full data read, to vary the call sequence further.
    for (size_t k = 0; k < count; k++) {
        const char *nm = names[k].c_str();
        matvar_t *vi = Mat_VarReadInfo(matfd, nm);
        if (vi != nullptr) {
            // Full data read into the already-parsed info struct — same
            // Mat_VarRead73 region, yet reached after a separate info open.
            Mat_VarReadDataAll(matfd, vi);
            Mat_VarGetSize(vi);
            consistency_oracle(vi);
            Mat_VarFree(vi);
        }
    }

    Mat_Close(matfd);
    return 0;
}