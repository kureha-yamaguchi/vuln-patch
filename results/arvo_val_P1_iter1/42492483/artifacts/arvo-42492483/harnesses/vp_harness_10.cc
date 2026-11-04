#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <string>
#include <vector>
#include "fuzzer_temp_file.h"
#include "matio.h"

#include <cstdio>
#include <cstring>

// Defensive variant-analysis harness for the HDF5/matio heap-buffer-overflow
// reached through Mat_VarRead73 -> H5Dread -> ... -> memcpy.
//
// Strategy:
//  (1) EXPLORE before anchoring: walk the directory, query metadata, read
//      cells/struct fields through the public API so that code paths distinct
//      from the generic reference harness get exercised first.
//  (2) ANCHOR: drive the full data read (Mat_VarReadDataAll / Mat_VarRead73)
//      which reproduces / probes the overflow region.
//  (3) ORACLE: cross-check the library's reported nbytes against the product
//      of dims * element-size recomputed independently. A correct
//      implementation must keep these consistent; a mismatch after a
//      successful allocation+read signals the sizing assumption the crash
//      frames depend on was violated without being caught.

static size_t SizeOfClassLocal(int class_type) {
    switch (class_type) {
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

// Recompute number of elements from rank/dims; returns false on overflow.
static bool SafeNelems(const matvar_t *matvar, size_t *out) {
    size_t nelems = 1;
    if (matvar == nullptr || matvar->dims == nullptr) {
        *out = 0;
        return true;
    }
    for (int i = 0; i < matvar->rank; i++) {
        size_t d = (size_t)matvar->dims[i];
        if (d != 0 && nelems > (SIZE_MAX / d)) {
            return false; /* overflow */
        }
        nelems *= d;
    }
    *out = nelems;
    return true;
}

static void CheckVar(matvar_t *matvar) {
    if (matvar == nullptr)
        return;

    size_t esz = SizeOfClassLocal(matvar->class_type);
    if (esz == 0)
        return; /* non-numeric class, skip the arithmetic oracle */

    size_t nelems = 0;
    if (!SafeNelems(matvar, &nelems))
        return; /* overflow in our own recompute: library may legitimately reject */

    /* Expected byte count (real part) */
    if (nelems != 0 && esz > (SIZE_MAX / esz)) {
        /* guard: avoid our own overflow */
    }
    if (nelems != 0 && nelems > (SIZE_MAX / esz))
        return; /* expected product would overflow; library should reject */

    size_t expected = nelems * esz;

    /* Only compare when data was actually materialised. matvar->nbytes is the
     * library's own view of the allocation size. If the data pointer is set,
     * the library believed the read succeeded with that many bytes. */
    if (matvar->data != nullptr && matvar->nbytes != 0) {
        /* For complex data the library stores two parts; account for that. */
        size_t expected_total = expected;
        if (matvar->isComplex)
            expected_total = expected; /* nbytes tracks one part's size in matio */

        /* The relation that must hold for any correct implementation:
         * the reported nbytes equals dims-product * element-size (per part).
         * A mismatch means the sizing that the H5Dread/memcpy path trusts
         * disagrees with the declared dimensions. */
        if (matvar->nbytes != expected_total) {
            fprintf(stderr,
                    "[oracle:nbytes_dims_mismatch] class=%d nbytes=%zu "
                    "expected=%zu nelems=%zu esz=%zu complex=%d\n",
                    (int)matvar->class_type, (size_t)matvar->nbytes,
                    expected_total, nelems, esz, matvar->isComplex);
            std::abort();
        }
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    FuzzerTemporaryFile temp_file(data, size);

    mat_t *matfd = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
    if (matfd == nullptr) {
        return 0;
    }

    /* ---- EXPLORE BEFORE ANCHOR ---- */

    size_t ndir = 0;
    char **dir = Mat_GetDir(matfd, &ndir);
    Mat_Rewind(matfd);

    /* First pass: read info only, query metadata, descend into containers
     * via public accessors (cells / struct fields) WITHOUT reading full data.
     * This drives Mat_VarRead73's STRUCT/CELL arms and the H5 group paths
     * along routes the generic reference harness does not take. */
    {
        matvar_t *info = nullptr;
        unsigned guard = 0;
        while (guard++ < 4096 && (info = Mat_VarReadNextInfo(matfd)) != nullptr) {
            /* metadata queries */
            Mat_VarGetSize(info);

            if (info->class_type == MAT_C_STRUCT) {
                int nfields = Mat_VarGetNumberOfFields(info);
                char * const *fieldnames = Mat_VarGetStructFieldnames(info);
                (void)fieldnames;
                if (nfields > 0) {
                    matvar_t *field = Mat_VarGetStructFieldByIndex(info, 0, 0);
                    (void)field;
                }
            } else if (info->class_type == MAT_C_CELL) {
                /* Mat_VarGetCell returns a single matvar_t* by linear index. */
                matvar_t *cell0 = Mat_VarGetCell(info, 0);
                (void)cell0;
            }

            Mat_VarFree(info);
        }
    }

    Mat_Rewind(matfd);

    /* Second pass: ANCHOR — read all data. This is the path that reaches
     * H5Dread -> ... -> memcpy, i.e. the crash region. The oracle runs on
     * each variable that the library believes it read successfully. */
    {
        matvar_t *matvar = nullptr;
        unsigned guard = 0;
        while (guard++ < 4096 && (matvar = Mat_VarReadNextInfo(matfd)) != nullptr) {
            Mat_VarReadDataAll(matfd, matvar);

            CheckVar(matvar);

            /* Descend into struct fields / cells to run the oracle on nested
             * numeric leaves that went through Mat_VarRead73 recursively. */
            if (matvar->class_type == MAT_C_STRUCT && matvar->data != nullptr) {
                int nfields = Mat_VarGetNumberOfFields(matvar);
                if (nfields > 0) {
                    for (int fi = 0; fi < nfields && fi < 64; fi++) {
                        matvar_t *field =
                            Mat_VarGetStructFieldByIndex(matvar, fi, 0);
                        CheckVar(field);
                    }
                }
            } else if (matvar->class_type == MAT_C_CELL && matvar->data != nullptr) {
                for (int ci = 0; ci < 64; ci++) {
                    matvar_t *cell = Mat_VarGetCell(matvar, ci);
                    if (cell == nullptr)
                        break;
                    CheckVar(cell);
                }
            }

            Mat_VarGetSize(matvar);
            Mat_VarFree(matvar);
        }
    }

    /* Named read of the first directory entry: another public entry point into
     * ReadData -> Mat_VarRead73 with a distinct lookup path. */
    if (dir != nullptr && ndir > 0 && dir[0] != nullptr) {
        matvar_t *named = Mat_VarRead(matfd, dir[0]);
        if (named != nullptr) {
            CheckVar(named);
            Mat_VarFree(named);
        }
    }

    Mat_Close(matfd);
    return 0;
}