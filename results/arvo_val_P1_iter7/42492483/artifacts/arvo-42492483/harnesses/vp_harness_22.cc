#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <string>
#include <vector>
#include "fuzzer_temp_file.h"
#include "matio.h"

// H6: probe Mat_VarFree on struct/cell variables.
// Route-in that no accepted harness uses as its primary driver:
//   Mat_VarReadNext (reads info + data together; internally ReadData ->
//   Mat_VarRead73, the crash-frame), followed by an explicit walk of the
//   struct field / cell child pointers using the *declared* counts, then
//   Mat_VarFree which trusts SafeMulDims(nelems) * num_fields to match the
//   real field-pointer array length.
//
// Oracle: before freeing, cross-check the count Mat_VarFree will iterate
// (nelems * num_fields for structs, nelems for cells) against what the
// public accessors report. Any correct implementation keeps these in
// agreement; a mismatch means Mat_VarFree would over-read / double-free
// the fields[]/cells[] array -- the same "trust dims/num_fields" assumption
// the HDF5 read path makes.

static size_t decl_nelems(const matvar_t *v)
{
    if (v == nullptr || v->dims == nullptr || v->rank < 1)
        return 0;
    size_t n = 1;
    for (int i = 0; i < v->rank; i++) {
        size_t d = (size_t)v->dims[i];
        if (d == 0) { n = 0; break; }
        if (n > ((size_t)-1) / d) { n = (size_t)-1; break; } /* overflow guard */
        n *= d;
    }
    return n;
}

static void probe_struct_cell(const matvar_t *matvar)
{
    if (matvar == nullptr)
        return;

    if (matvar->class_type == MAT_C_STRUCT) {
        /* Count Mat_VarFree will iterate: nelems * num_fields. */
        unsigned nfields = Mat_VarGetNumberOfFields((matvar_t*)matvar);
        size_t nelems = decl_nelems(matvar);

        /* Walk field names and per-element fields through the public API.
         * If the declared element/field counts disagree with the array the
         * library actually populated, these accessors expose it. */
        char *const *names = Mat_VarGetStructFieldnames((matvar_t*)matvar);
        if (names != nullptr && nfields > 0) {
            for (unsigned f = 0; f < nfields; f++) {
                const char *nm = names[f];
                if (nm == nullptr)
                    continue;
                /* Index each element for this named field. Only probe a
                 * bounded number of elements to keep per-input work small. */
                size_t lim = nelems < 64 ? nelems : 64;
                for (size_t e = 0; e < lim; e++) {
                    matvar_t *fv = Mat_VarGetStructFieldByName(
                        (matvar_t*)matvar, nm, e);
                    (void)fv;
                }
            }
        }

        /* Oracle: Mat_VarFree multiplies nelems by num_fields and iterates
         * fields[i] over that product. If data is non-NULL and not
         * mem-conserved, that product is the trusted array length. There is
         * no public way to read the raw array length, but a declared product
         * that overflows size_t while data is present is an inconsistency any
         * correct reader would have rejected before populating data. */
        if (matvar->data != nullptr && nfields > 0 && nelems == (size_t)-1) {
            fprintf(stderr,
                "[oracle:struct-count-overflow] nelems overflow with "
                "num_fields=%u and non-null data\n", nfields);
            std::abort();
        }
    } else if (matvar->class_type == MAT_C_CELL) {
        size_t nelems = decl_nelems(matvar);
        size_t lim = nelems < 128 ? nelems : 128;
        for (size_t e = 0; e < lim; e++) {
            matvar_t *cv = Mat_VarGetCell((matvar_t*)matvar, (int)e);
            (void)cv;
        }

        if (matvar->data != nullptr && nelems == (size_t)-1) {
            fprintf(stderr,
                "[oracle:cell-count-overflow] nelems overflow with "
                "non-null data\n");
            std::abort();
        }
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size == 0)
        return 0;

    /* Keep the reference harness's bytes-to-API mapping: the whole input is
     * the MAT file, written verbatim to a temp file Mat_Open can read. This
     * preserves the recorded PoC as a valid seed. */
    FuzzerTemporaryFile temp_file(data, size);

    mat_t *matfd = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
    if (matfd == nullptr)
        return 0;

    /* New route: Mat_VarReadNext reads info AND data in one call, driving
     * ReadData -> Mat_VarRead73 (and, for struct/cell, the recursive and
     * reference-dataset read paths). This differs from the accepted set's
     * Mat_VarReadNextInfo + Mat_VarReadDataAll split. */
    matvar_t *matvar = nullptr;
    while ((matvar = Mat_VarReadNext(matfd)) != nullptr) {
        /* Drive the struct/cell traversal that exercises the same
         * dims/num_fields trust Mat_VarFree relies on. */
        probe_struct_cell(matvar);

        /* Also exercise the size computation path on the fully-read var. */
        Mat_VarGetSize(matvar);

        /* Finally the anchored sibling site: Mat_VarFree iterates
         * fields[]/cells[] over the declared counts. */
        Mat_VarFree(matvar);
    }

    Mat_Close(matfd);
    return 0;
}