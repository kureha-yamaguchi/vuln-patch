#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

#include "fuzzer_temp_file.h"
#include "matio.h"

// Sibling-bug harness for the HDF5/MAT7.3 read path crash whose root cause is:
//   Mat_VarRead73() computes matvar->nbytes from the MAT-file's own declared
//   class/dims/type, allocates exactly that many bytes, and then hands the
//   buffer to H5Dread()/H5D__read()/.../H5VM_memcpyvv()/memcpy().  The HDF5
//   dataset's on-disk layout can describe a *different* (larger) element count
//   than matio computed, so memcpy reads past the malloc'd buffer.
//
// The reference harness drives the generic Mat_VarReadDataAll() path.  Here we
// deliberately diverge:
//   - we exercise Mat_VarReadNext / Mat_VarRead (by-name) entry points, which
//     take different routes into ReadData() -> Mat_VarRead73(), and we also
//     re-read the same variable by name repeatedly (re-entrant use), driving
//     the Mat_H5ReadNextReferenceData / struct-field recursion siblings.
//   - we add an oracle: for any variable that the library claims to have fully
//     read (data != NULL), the number of bytes it allocated (nbytes) must be
//     consistent with its own advertised class size * element count.  A fix
//     that merely clamped the memcpy length but left nbytes/dims inconsistent
//     would still trip this oracle.

static size_t sizeof_class(enum matio_classes ct) {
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

static void oracle_check(matvar_t *matvar) {
    if (matvar == nullptr)
        return;
    if (matvar->data == nullptr)
        return;

    size_t esize = sizeof_class(matvar->class_type);
    if (esize == 0)
        return; /* only numeric classes have a simple size relation */

    /* Compute element count from the variable's own advertised dimensions. */
    if (matvar->rank <= 0 || matvar->dims == nullptr)
        return;

    size_t nelems = 1;
    bool overflow = false;
    for (int i = 0; i < matvar->rank; i++) {
        size_t d = matvar->dims[i];
        if (d != 0 && nelems > (size_t)-1 / d) {
            overflow = true;
            break;
        }
        nelems *= d;
    }
    if (overflow)
        return;

    /* Expected byte count that the loaded buffer must be able to hold.
       For complex data matio stores two separate arrays, each nelems*esize;
       nbytes tracks the per-component size, so compare against that. */
    if (nelems != 0 && esize > (size_t)-1 / nelems)
        return; /* would overflow; library should have rejected it */
    size_t expected = nelems * esize;

    /* Relation true of ANY correct implementation: the number of bytes the
       library allocated/populated for this variable must be at least the
       number of bytes implied by its own dims * element-size.  If nbytes is
       smaller than what dims*esize demands, then whatever got memcpy'd into
       matvar->data either overran the buffer or the metadata is internally
       inconsistent -- both are the root-cause symptom. */
    if (matvar->nbytes != 0 && matvar->nbytes < expected) {
        fprintf(stderr,
                "[oracle:nbytes_vs_dims] class=%d rank=%d esize=%zu nelems=%zu "
                "expected>=%zu but nbytes=%zu\n",
                (int)matvar->class_type, matvar->rank, esize, nelems,
                expected, matvar->nbytes);
        std::abort();
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    /* Keep the reference harness's exact bytes->API mapping: raw bytes become
       a temporary file that Mat_Open parses.  This preserves PoC validity. */
    FuzzerTemporaryFile temp_file(data, size);

    mat_t *matfd = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
    if (matfd == nullptr)
        return 0;

    /* First pass: enumerate variables via Mat_VarReadNext (full read).
       This is a DIFFERENT entry point than the reference's
       Mat_VarReadNextInfo + Mat_VarReadDataAll, routing through ReadData(). */
    std::vector<std::string> names;
    for (;;) {
        matvar_t *matvar = Mat_VarReadNext(matfd);
        if (matvar == nullptr)
            break;

        if (matvar->name != nullptr)
            names.push_back(matvar->name);

        /* Drive the full read path into Mat_VarRead73 / H5Dread. */
        oracle_check(matvar);

        Mat_VarGetSize(matvar);
        Mat_VarFree(matvar);
    }

    /* Second pass: re-read the discovered variables BY NAME.  Mat_VarRead
       takes yet another route into ReadData()->Mat_VarRead73(), and reading
       struct/cell variables recurses through the field/reference siblings
       (Mat_H5ReadNextReferenceData).  Repeated/re-entrant reads of the same
       named variable also exercise the hdf5_name / hdf5_ref branches. */
    Mat_Rewind(matfd);
    for (size_t i = 0; i < names.size(); i++) {
        matvar_t *matvar = Mat_VarRead(matfd, names[i].c_str());
        if (matvar == nullptr)
            continue;

        oracle_check(matvar);

        /* Explore nested fields for struct/cell variables to drive the
           recursive Mat_VarRead73 / reference-data siblings. */
        if (matvar->class_type == MAT_C_STRUCT ||
            matvar->class_type == MAT_C_CELL) {
            int nfields = 0;
            char *const *fieldnames = Mat_VarGetStructFieldnames(matvar);
            (void)fieldnames;
            /* Touch every field element where available. */
            size_t nelems = 1;
            for (int r = 0; r < matvar->rank && matvar->dims; r++)
                nelems *= matvar->dims[r];
            if (matvar->class_type == MAT_C_STRUCT)
                nfields = Mat_VarGetNumberOfFields(matvar);
            for (size_t e = 0; e < nelems && e < 64; e++) {
                for (int f = 0; f < nfields; f++) {
                    matvar_t *fv =
                        Mat_VarGetStructFieldByIndex(matvar, (size_t)f, e);
                    oracle_check(fv);
                }
            }
        }

        Mat_VarGetSize(matvar);
        Mat_VarFree(matvar);
    }

    /* Third pass (re-entrant): run the generic read-all path once more over a
       rewound handle, mixing the two readers to catch state-dependent sibling
       paths the single-pass reference harness never reaches. */
    Mat_Rewind(matfd);
    matvar_t *matvar = nullptr;
    while ((matvar = Mat_VarReadNextInfo(matfd)) != nullptr) {
        Mat_VarReadDataAll(matfd, matvar);
        oracle_check(matvar);
        Mat_VarFree(matvar);
    }

    Mat_Close(matfd);
    return 0;
}