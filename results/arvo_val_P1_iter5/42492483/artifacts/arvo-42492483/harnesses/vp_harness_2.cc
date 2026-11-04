#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <string>
#include <vector>

#include "fuzzer_temp_file.h"
#include "matio.h"

// H3: Mat_H5ReadNextReferenceData — reach the struct/cell reference-dereference
// path. Mat_VarRead73's MAT_C_STRUCT branch iterates fields; a field stored as
// a dataset of object references is dereferenced via Mat_H5ReadNextReferenceData,
// which in turn drives H5Dread into the same dims-vs-layout mismatch.
//
// Route differentiator vs the generic reference harness:
//   - we explicitly enumerate the directory with Mat_GetDir, then read each
//     named variable with Mat_VarRead (the by-name read path), which populates
//     matvar from HDF5 and dives through Mat_VarRead73's STRUCT/CELL branch into
//     the referenced-dataset read path. We then also recursively walk any
//     struct/cell fields and force their data to be read, so fields stored as
//     reference datasets are exercised.
//   - We call Mat_VarReadInfo + Mat_VarReadDataAll on sub-structures to drive
//     the reference-dereference loop.
//
// The reference harness drove the file generically; here we deliberately take
// the named-variable + struct-field-descent route into
// Mat_H5ReadNextReferenceData. The anchored faulting call is the same H5Dread,
// but reached along the reference path the fix may not have hardened.

static void init_lib() {
    static bool done = false;
    if (!done) {
        // Quiet the library's logging so per-input work stays fast.
        Mat_LogInit("matio_fuzzer");
        done = true;
    }
}

// Recursively drive struct/cell field data to exercise reference datasets.
static void descend(mat_t *mat, matvar_t *var, int depth) {
    if (var == nullptr || depth > 6)
        return;

    // Force all data (including referenced datasets) to be read.
    Mat_VarReadDataAll(mat, var);
    Mat_VarGetSize(var);

    if (var->class_type == MAT_C_STRUCT || var->class_type == MAT_C_CELL) {
        // matvar->data holds the array of field/cell matvar_t pointers.
        matvar_t **fields = (matvar_t **)var->data;
        if (fields != nullptr) {
            // Walk struct fields by name to also hit by-name descent.
            if (var->class_type == MAT_C_STRUCT) {
                char *const *names = Mat_VarGetStructFieldnames(var);
                int nfields = Mat_VarGetNumberOfFields(var);
                (void)names;
                (void)nfields;
            }
            // Determine how many elements to walk conservatively.
            size_t nelems = 1;
            for (int i = 0; i < var->rank && var->dims != nullptr; i++) {
                size_t d = var->dims[i];
                if (d == 0) { nelems = 0; break; }
                // Avoid runaway; cap product.
                if (d > 1024) d = 1024;
                nelems *= d;
                if (nelems > 65536) { nelems = 65536; break; }
            }
            size_t nfields = (var->class_type == MAT_C_STRUCT)
                                 ? (size_t)Mat_VarGetNumberOfFields(var)
                                 : 1;
            size_t total = nelems * (nfields ? nfields : 1);
            if (total > 65536) total = 65536;
            for (size_t i = 0; i < total; i++) {
                if (fields[i] != nullptr)
                    descend(mat, fields[i], depth + 1);
            }
        }
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    init_lib();

    // Keep the reference harness bytes-to-API mapping: whole (data,size) is the
    // MAT file image. The recorded PoC is a v7.3 (HDF5) MAT file; mutations of it
    // will vary the referenced-dataset layout/dims that control this site.
    if (size == 0)
        return 0;

    FuzzerTemporaryFile temp_file(data, size);

    mat_t *mat = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
    if (mat == nullptr)
        return 0;

    // Enumerate the directory: this gives us variable names so we can take the
    // by-name read path into Mat_VarRead73's STRUCT/CELL branch, which reaches
    // Mat_H5ReadNextReferenceData for fields stored as reference datasets.
    size_t ndir = 0;
    char **dir = Mat_GetDir(mat, &ndir);

    if (dir != nullptr && ndir > 0) {
        // Cap how many variables we touch to keep per-input work bounded.
        size_t limit = ndir;
        if (limit > 64) limit = 64;
        for (size_t i = 0; i < limit; i++) {
            if (dir[i] == nullptr)
                continue;
            // Mat_VarRead reads the variable AND its data; for a struct/cell
            // variable it descends through Mat_VarRead73 into the referenced
            // dataset read path (the H3 route).
            matvar_t *var = Mat_VarRead(mat, dir[i]);
            if (var != nullptr) {
                // Additionally drive descent to exercise reference datasets in
                // nested struct/cell fields.
                descend(mat, var, 0);
                Mat_VarFree(var);
            }
        }
    }

    // Also sweep via the sequential info path, forcing data read, to catch
    // variables not surfaced cleanly by name and drive the same reference path.
    Mat_Rewind(mat);
    matvar_t *matvar = nullptr;
    size_t guard = 0;
    while ((matvar = Mat_VarReadNextInfo(mat)) != nullptr && guard < 64) {
        descend(mat, matvar, 0);
        Mat_VarFree(matvar);
        guard++;
    }

    Mat_Close(mat);
    return 0;
}