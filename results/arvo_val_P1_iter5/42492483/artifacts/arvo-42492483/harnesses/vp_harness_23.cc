#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

#include "fuzzer_temp_file.h"
#include "matio.h"

// H5 route (H5D__compact_readvv) can only be reached in this project through
// matio's HDF5 reader, since hdf5.h is not on the include path. We keep the
// reference harness's exact byte-to-API mapping (so the recorded PoC still
// drives H5Dread -> H5D__compact_readvv via Mat_VarRead73), and open a NEW
// route by using Mat_VarReadNext (the sequential full read path, not called by
// any accepted harness) to re-walk the same parsed state and force the compact
// read a second way. We also add a metamorphic oracle on the dims/nbytes
// relation that the root cause violates.

static void mat_init_once() {
    static bool inited = false;
    if (!inited) {
        inited = true;
        Mat_LogInit("matio_fuzzer");
    }
}

// Oracle: for a materialised numeric/char variable, nbytes must equal
// product(dims) * element_size. The root cause is precisely that matio sizes
// the destination from dims*class-size while the HDF5 layout drives the copy;
// if a (hypothetical) fix clamps nbytes or the read but leaves them disagreeing,
// this catches the silent inconsistency that the crash symptom hid.
static void check_size_consistency(matvar_t *v) {
    if (v == nullptr)
        return;
    if (v->data == nullptr)
        return;
    if (v->rank <= 0 || v->dims == nullptr)
        return;

    // Only check simple leaf numeric/char classes where nbytes is a flat buffer.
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
    if (elem == 0)
        return;

    size_t nelems = 1;
    for (int i = 0; i < v->rank; i++) {
        size_t d = (size_t)v->dims[i];
        // guard overflow — if it would overflow, don't make a false claim
        if (d != 0 && nelems > (size_t)-1 / d)
            return;
        nelems *= d;
    }

    size_t expected = nelems * elem;
    if (v->isComplex) {
        // complex doubles the storage; allow either accounting but don't
        // false-positive: only assert the simple real case.
        return;
    }

    if (v->nbytes != expected) {
        fprintf(stderr,
                "[oracle:dims_nbytes] nbytes=%zu != dims_product*elem=%zu "
                "(rank=%d class=%d datatype=%d)\n",
                (size_t)v->nbytes, expected, v->rank,
                (int)v->class_type, (int)v->data_type);
        std::abort();
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    mat_init_once();

    // Keep the reference harness byte-to-API mapping EXACTLY: write the raw
    // fuzz bytes to a temp file and open as a MAT file. This preserves the PoC
    // as a valid seed that still reaches the compact-read memcpy site.
    FuzzerTemporaryFile temp_file(data, size);

    mat_t *matfd = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
    if (matfd == nullptr)
        return 0;

    // NEW ROUTE: use Mat_VarReadNext (sequential full read, not exercised by
    // any accepted harness) to drive each variable's data through the HDF5
    // compact/contiguous read path. This reaches H5Dread -> H5D__compact_readvv
    // via Mat_VarRead73 along a different entry (ReadData from the sequential
    // walk) than Mat_VarReadNextInfo + Mat_VarReadDataAll.
    matvar_t *matvar = nullptr;
    int count = 0;
    while ((matvar = Mat_VarReadNext(matfd)) != nullptr) {
        // Drive the parsed state deeper: size accounting + consistency oracle.
        Mat_VarGetSize(matvar);
        check_size_consistency(matvar);

        // Also walk struct/cell members so the reference-dereference and cell
        // member read paths (Mat_H5ReadNextReferenceData / Mat_VarGetCell /
        // Mat_VarGetStructFieldByIndex) are exercised on the same bytes.
        if (matvar->class_type == MAT_C_CELL) {
            size_t ncells = 1;
            for (int i = 0; i < matvar->rank && matvar->dims; i++)
                ncells *= (size_t)matvar->dims[i];
            if (ncells > 65536) ncells = 65536;
            for (size_t i = 0; i < ncells; i++) {
                matvar_t *cell = Mat_VarGetCell(matvar, (int)i);
                check_size_consistency(cell);
            }
        } else if (matvar->class_type == MAT_C_STRUCT) {
            int nf = Mat_VarGetNumberOfFields(matvar);
            for (int i = 0; i < nf; i++) {
                matvar_t *f = Mat_VarGetStructFieldByIndex(matvar, (size_t)i, 0);
                check_size_consistency(f);
            }
        }

        Mat_VarFree(matvar);

        if (++count > 4096)
            break;
    }

    Mat_Close(matfd);
    return 0;
}