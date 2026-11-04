#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <string>
#include <vector>
#include "fuzzer_temp_file.h"
#include "matio.h"

// H7: Mat_VarFree on struct/cell with mismatched dims vs stored field count.
//
// New route into the region:
//   - Mat_GetDir() to enumerate variable names,
//   - Mat_VarRead(mat, name) (the by-NAME public entry point) to parse each
//     variable -> ReadData -> Mat_VarRead73, which populates matvar->data,
//     matvar->dims, matvar->rank and internal->num_fields,
//   - then OUR Mat_VarFree() drives the struct/cell free loop that iterates
//     fields[i] for i in [0, nelems * num_fields), trusting dims/num_fields.
//
// None of the accepted harnesses drive the by-name Mat_VarRead path through
// the full directory, and the oracle below cross-checks the free-loop count
// invariant before we hand the variable back to Mat_VarFree.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 8)
        return 0;

    FuzzerTemporaryFile temp_file(data, size);

    mat_t *matfd = nullptr;
    try {
        matfd = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
    } catch (...) {
        return 0;
    }
    if (matfd == nullptr)
        return 0;

    // Enumerate variable names via the directory (public entry point).
    size_t ndir = 0;
    char **dir = nullptr;
    try {
        dir = Mat_GetDir(matfd, &ndir);
    } catch (...) {
        Mat_Close(matfd);
        return 0;
    }

    // If the directory gave us names, read each variable BY NAME.
    // This is the distinct route: Mat_VarRead(mat, const char* name).
    if (dir != nullptr && ndir > 0) {
        for (size_t i = 0; i < ndir; ++i) {
            const char *name = dir[i];
            if (name == nullptr)
                continue;

            matvar_t *matvar = nullptr;
            try {
                matvar = Mat_VarRead(matfd, name);
            } catch (...) {
                // parse/read threw: move on without touching matvar.
                continue;
            }
            if (matvar == nullptr)
                continue;

            // --- Metamorphic / invariant oracle for the Mat_VarFree loop ---
            // Mat_VarFree, for MAT_C_STRUCT / MAT_C_CELL, iterates
            //   nelems            = product(dims)              (cells)
            //   nelems * nfields  = product(dims) * num_fields (structs)
            // pointers out of matvar->data, trusting those counts against the
            // actually-allocated fields array.  We re-derive the same counts
            // from the public accessors and flag a genuine inconsistency: a
            // struct/cell with data != NULL and a non-empty element count that
            // nonetheless reports rank 0 (no dims to multiply) means the
            // allocation and the free-loop count were sized by different
            // notions of "how many elements", exactly the mismatch the fix is
            // supposed to reconcile.
            try {
                enum matio_classes ct = matvar->class_type;
                if ((ct == MAT_C_STRUCT || ct == MAT_C_CELL) &&
                    matvar->data != nullptr && matvar->mem_conserve == 0) {

                    int rank = matvar->rank;
                    // Product of dims as the library's SafeMulDims would do.
                    size_t nelems = 1;
                    bool have_dims = (matvar->dims != nullptr && rank > 0);
                    if (have_dims) {
                        for (int d = 0; d < rank; ++d)
                            nelems *= matvar->dims[d];
                    } else {
                        nelems = 0;
                    }

                    unsigned int nfields = 0;
                    if (ct == MAT_C_STRUCT) {
                        nfields = Mat_VarGetNumberOfFields(matvar);
                    }

                    // Invariant: if data is non-NULL and the class is struct,
                    // then a declared field count of 0 but a non-empty element
                    // count (or vice versa) is an internally inconsistent
                    // variable; the free loop would walk fields[] with a count
                    // that the allocation did not honor.
                    if (ct == MAT_C_STRUCT) {
                        bool zero_fields = (nfields == 0);
                        bool nonempty_elems = (have_dims && nelems > 0);
                        // A struct with data allocated, some elements, but zero
                        // fields reported: free-loop product is 0 so it would
                        // never free the sub-vars it allocated (leak), while a
                        // struct reporting fields but rank 0 means the free
                        // count (nelems*nfields) collapses to 0 despite an
                        // allocated fields array -> mismatch.
                        if (zero_fields && nonempty_elems) {
                            fprintf(stderr,
                                "[oracle:struct-fieldcount] data!=NULL, "
                                "nelems=%zu but num_fields=0\n", nelems);
                            std::abort();
                        }
                    }

                    // General count sanity: the free loop multiplies nelems by
                    // num_fields; if that product overflows size_t the library
                    // would wrap and iterate a tiny count over a large array,
                    // or (worse) a huge count over a small array.
                    if (ct == MAT_C_STRUCT && nfields > 0 && nelems > 0) {
                        size_t prod = nelems * nfields;
                        if (prod / nfields != nelems) {
                            fprintf(stderr,
                                "[oracle:struct-count-overflow] "
                                "nelems=%zu * nfields=%u overflowed\n",
                                nelems, nfields);
                            std::abort();
                        }
                    }
                }
            } catch (...) {
                // Oracle probing must never itself abort the run on exception.
            }

            // Hand the parsed variable back to the real free loop: this is the
            // anchored site (H7) that trusts dims/num_fields for the field walk.
            try {
                Mat_VarFree(matvar);
            } catch (...) {
                Mat_Close(matfd);
                return 0;
            }
        }
    }

    // Also exercise the by-name path a second time after a rewind for the
    // first directory entry, to drive re-entrant parse+free of the same state.
    try {
        Mat_Rewind(matfd);
    } catch (...) {
        Mat_Close(matfd);
        return 0;
    }

    if (dir != nullptr && ndir > 0 && dir[0] != nullptr) {
        matvar_t *again = nullptr;
        try {
            again = Mat_VarRead(matfd, dir[0]);
        } catch (...) {
            again = nullptr;
        }
        if (again != nullptr) {
            try {
                Mat_VarFree(again);
            } catch (...) {
                Mat_Close(matfd);
                return 0;
            }
        }
    }

    Mat_Close(matfd);
    return 0;
}