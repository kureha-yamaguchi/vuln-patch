#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <string>
#include <vector>

#include "fuzzer_temp_file.h"
#include "matio.h"

// H2: Mat_H5ReadNextReferenceData sibling.
//
// Root cause: the MAT 7.3 / HDF5 readers trust the dims/rank/nbytes they compute
// from matvar metadata to agree with the actual HDF5 dataset storage layout, then
// malloc(nbytes) and hand the buffer to H5Dread with H5S_ALL. If the on-disk
// layout is larger than the computed buffer, H5VM_memcpyvv over-reads/over-writes.
//
// The reference harness drives the generic walk (Mat_VarReadNextInfo /
// Mat_VarReadDataAll). The struct/cell branch of Mat_VarRead73 dispatches field
// datasets of references into Mat_H5ReadNextReferenceData, which recurses back
// into Mat_VarRead73 and the same H5Dread trust. To reach that helper we need the
// library to parse a MAT 7.3 (HDF5) container holding a struct/cell whose fields
// carry object references (hdf5_ref>0) — exactly the case the recorded PoC's
// container shape can mutate into.
//
// We keep the PoC byte-to-API mapping identical to the reference harness
// (the whole (data,size) buffer becomes the MAT file, written to a temp file and
// opened with Mat_Open), so the seed remains valid. We then diverge by reading
// *every* variable fully — including structs/cells — and, crucially, by also
// explicitly dereferencing/recursing through each field via the public
// Mat_VarGetStructs / Mat_VarGetCell accessors so that struct/cell field reference
// datasets get driven through Mat_VarRead73 -> Mat_H5ReadNextReferenceData.
//
// We do NOT clamp or sanitize any carved field: the fuzzer owns the HDF5 layout
// and the declared dims, which is what controls the overflow.

static void init_once() {
    static bool done = false;
    if (!done) {
        // Silence matio's logging/error handlers so a parse error doesn't abort.
        Mat_LogInitFunc("matio_fuzzer", nullptr);
        done = true;
    }
}

// Fully materialise a variable and, for struct/cell containers, walk into the
// children so their (possibly reference-backed) field datasets are read via
// Mat_VarRead73 -> Mat_H5ReadNextReferenceData.
static void deep_read(mat_t *mat, matvar_t *var) {
    if (var == nullptr)
        return;

    // Read all data for this variable (drives the H5Dread path for leaf types
    // and the field-dispatch for struct/cell).
    Mat_VarReadDataAll(mat, var);
    Mat_VarGetSize(var);

    switch (var->class_type) {
        case MAT_C_STRUCT: {
            // Enumerate every field of every element; each field is itself a
            // matvar whose reference dataset (if any) was dispatched into
            // Mat_H5ReadNextReferenceData during the parent's read.
            char * const *field_names = Mat_VarGetStructFieldnames(var);
            int nfields = Mat_VarGetNumberOfFields(var);
            size_t nelems = 1;
            for (int d = 0; d < var->rank; d++) {
                if (var->dims)
                    nelems *= var->dims[d];
            }
            for (size_t e = 0; e < nelems; e++) {
                for (int f = 0; f < nfields; f++) {
                    const char *fname =
                        (field_names && field_names[f]) ? field_names[f] : nullptr;
                    matvar_t *field = nullptr;
                    if (fname != nullptr) {
                        field = Mat_VarGetStructFieldByName(var, fname, e);
                    }
                    if (field != nullptr) {
                        // Field is owned by the parent; read its data in place.
                        Mat_VarReadDataAll(mat, field);
                        Mat_VarGetSize(field);
                    }
                }
            }
            break;
        }
        case MAT_C_CELL: {
            matvar_t **cells = Mat_VarGetCells(var);
            if (cells != nullptr) {
                size_t nelems = 1;
                for (int d = 0; d < var->rank; d++) {
                    if (var->dims)
                        nelems *= var->dims[d];
                }
                for (size_t e = 0; e < nelems; e++) {
                    matvar_t *cell = cells[e];
                    if (cell != nullptr) {
                        Mat_VarReadDataAll(mat, cell);
                        Mat_VarGetSize(cell);
                    }
                }
            }
            break;
        }
        default:
            break;
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    init_once();

    // Keep the reference harness's byte-to-API mapping exactly: the entire
    // (data,size) buffer is the MAT file. The recorded PoC (a MAT 7.3 / HDF5
    // file) therefore remains a valid seed that the fuzzer can mutate into
    // struct/cell containers with reference-backed fields.
    FuzzerTemporaryFile temp_file(data, size);

    mat_t *mat = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
    if (mat == nullptr)
        return 0;

    // Touch the directory so lazy metadata is realised, then rewind.
    size_t ndir = 0;
    Mat_GetDir(mat, &ndir);
    Mat_Rewind(mat);

    // Walk every top-level variable and drive it (and its struct/cell children)
    // through the full read path. This is where MAT_C_STRUCT / MAT_C_CELL
    // dispatch field reference datasets into Mat_H5ReadNextReferenceData.
    matvar_t *var = nullptr;
    while ((var = Mat_VarReadNextInfo(mat)) != nullptr) {
        deep_read(mat, var);
        Mat_VarFree(var);
    }

    Mat_Close(mat);
    return 0;
}