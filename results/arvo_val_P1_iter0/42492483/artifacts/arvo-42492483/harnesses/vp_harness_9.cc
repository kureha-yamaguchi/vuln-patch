// Sibling-bug harness for the HDF5/matio MAT 7.3 read path.
//
// Original crash: heap-buffer-overflow READ in memcpy, reached from
//   Mat_VarRead73 -> H5Dread -> ... -> H5VM_memcpyvv.
// Root cause: matio trusts the HDF5 dataset layout/dims to size the
// destination buffer (matvar->nbytes via SafeMulDims/SafeMul on the dims
// it recorded), but the actual H5Dread transfer is driven by the on-disk
// dataspace/layout, so a mismatch makes HDF5 copy more bytes than matio
// allocated.
//
// The reference harness drives Mat_VarReadDataAll generically. To probe
// SIBLING paths through the same root cause we:
//   * keep the exact bytes-to-API mapping (write (data,size) verbatim to a
//     temp file, Mat_Open it) so the recorded PoC remains a valid seed;
//   * exercise alternative entry points into Mat_VarRead73's call graph:
//       - Mat_VarRead (random access by name) which routes through ReadData,
//       - Mat_VarReadNext (sequential), both of which call Mat_VarRead73,
//       - re-reading the same variable (re-entrant use),
//     so we reach ReadData / Mat_H5ReadNextReferenceData route-ins the
//     reference harness never touches.
//   * add a metamorphic oracle: for a correctly-read numeric/char variable,
//     the allocated byte count matvar->nbytes must equal the product of the
//     dimensions times the element size. If matio reports nbytes that is
//     inconsistent with its own dims*elemsize, that is the same sizing
//     disagreement that underlies the overflow — report it before any
//     sanitizer-visible corruption.

#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <cstdio>
#include <string>
#include <vector>

#include "fuzzer_temp_file.h"
#include "matio.h"

static size_t elem_size_for_class(const matvar_t *v) {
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
        default: return 0; /* unknown / variable */
    }
}

static void check_consistency(const matvar_t *v) {
    if (v == nullptr || v->data == nullptr)
        return;
    size_t es = elem_size_for_class(v);
    if (es == 0)
        return;                 /* skip non-fixed-width / aggregate types */
    if (v->rank <= 0 || v->dims == nullptr)
        return;

    /* Compute dims product with overflow guarding; bail on overflow so we
       don't raise false positives on inputs the library itself rejects. */
    size_t nelems = 1;
    for (int i = 0; i < v->rank; ++i) {
        size_t d = (size_t)v->dims[i];
        if (d != 0 && nelems > (size_t)-1 / d)
            return;             /* would overflow -> matio would have erred */
        nelems *= d;
    }
    if (es != 0 && nelems > (size_t)-1 / es)
        return;
    size_t expected = nelems * es;

    /* Complex storage is split into two halves but nbytes still accounts for
       both; element-count * element-size should match nbytes for real data,
       and be a divisor relationship for complex. Only assert the clean,
       universally-true relation to avoid false positives. */
    if (!v->isComplex) {
        if (v->nbytes != expected) {
            fprintf(stderr,
                "[oracle:nbytes_dims_mismatch] class=%d rank=%d es=%zu "
                "nelems=%zu expected=%zu nbytes=%zu\n",
                (int)v->class_type, v->rank, es, nelems, expected,
                (size_t)v->nbytes);
            std::abort();
        }
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    /* Same bytes-to-API mapping as the reference harness: raw file bytes. */
    FuzzerTemporaryFile temp_file(data, size);

    mat_t *matfd = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
    if (matfd == nullptr)
        return 0;

    /* ---- Path A: directory-driven random access via Mat_VarRead ----
       Mat_VarRead -> ReadData -> Mat_VarRead73 : a route-in the reference
       harness (which only uses Mat_VarReadNextInfo/ReadDataAll) never takes. */
    size_t ndir = 0;
    char **dir = Mat_GetDir(matfd, &ndir);
    if (dir != nullptr) {
        for (size_t i = 0; i < ndir; ++i) {
            if (dir[i] == nullptr)
                continue;
            matvar_t *v = Mat_VarRead(matfd, dir[i]);
            if (v != nullptr) {
                check_consistency(v);
                /* Re-entrant / repeated read of the same name to stress the
                   reference-data path and reused internal ids. */
                matvar_t *v2 = Mat_VarRead(matfd, dir[i]);
                if (v2 != nullptr) {
                    check_consistency(v2);
                    Mat_VarFree(v2);
                }
                Mat_VarFree(v);
            }
        }
    }

    /* ---- Path B: sequential full read via Mat_VarReadNext ----
       Mat_VarReadNext also routes through ReadData -> Mat_VarRead73, and
       covers structs/cells whose fields recurse into Mat_VarRead73 and
       Mat_H5ReadNextReferenceData. */
    Mat_Rewind(matfd);
    matvar_t *mv = nullptr;
    unsigned guard = 0;
    while ((mv = Mat_VarReadNext(matfd)) != nullptr && guard < 4096u) {
        check_consistency(mv);
        /* Also compute reported in-memory size; exercises Mat_VarGetSize on
           the fully materialised (possibly nested) variable. */
        Mat_VarGetSize(mv);
        Mat_VarFree(mv);
        ++guard;
    }

    /* ---- Path C: info-then-data, the reference ordering, but followed by a
       second ReadDataAll to probe re-read of already-populated variables. */
    Mat_Rewind(matfd);
    matvar_t *info = nullptr;
    guard = 0;
    while ((info = Mat_VarReadNextInfo(matfd)) != nullptr && guard < 4096u) {
        Mat_VarReadDataAll(matfd, info);
        check_consistency(info);
        Mat_VarReadDataAll(matfd, info);   /* re-entrant data read */
        check_consistency(info);
        Mat_VarFree(info);
        ++guard;
    }

    Mat_Close(matfd);
    return 0;
}