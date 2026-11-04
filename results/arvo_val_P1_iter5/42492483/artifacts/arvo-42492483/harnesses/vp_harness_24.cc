#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <string>
#include <vector>

#include "fuzzer_temp_file.h"
#include "matio.h"

// H5: drive the HDF5 compact/contig read path via matio's public API, but
// along a DIFFERENT route than the reference harness: use Mat_VarReadDataLinear
// and explicit struct/cell field traversal, forcing the reference-dereference
// read path (Mat_H5ReadNextReferenceData) which no accepted harness exercises.

static void explore_var(mat_t *mat, matvar_t *matvar, int depth);

static void explore_fields(mat_t *mat, matvar_t *matvar, int depth)
{
    if (depth > 6 || matvar == nullptr)
        return;

    // Struct: walk fields by index -> reaches Mat_VarGetStructFieldByIndex and,
    // for reference datasets, Mat_H5ReadNextReferenceData via the read-all path.
    if (matvar->class_type == MAT_C_STRUCT) {
        unsigned nfields = Mat_VarGetNumberOfFields(matvar);
        // Number of elements in the struct array.
        size_t nelems = 1;
        for (int i = 0; i < matvar->rank; i++) {
            if (matvar->dims[i] == 0) { nelems = 0; break; }
            nelems *= matvar->dims[i];
        }
        if (nelems > 64) nelems = 64;
        for (size_t e = 0; e < nelems; e++) {
            for (unsigned f = 0; f < nfields && f < 64; f++) {
                matvar_t *field =
                    Mat_VarGetStructFieldByIndex(matvar, f, e);
                explore_var(mat, field, depth + 1);
            }
        }
    }

    // Cell: walk cells -> reaches Mat_VarGetCell and the reference path.
    if (matvar->class_type == MAT_C_CELL) {
        size_t ncells = 1;
        for (int i = 0; i < matvar->rank; i++) {
            if (matvar->dims[i] == 0) { ncells = 0; break; }
            ncells *= matvar->dims[i];
        }
        if (ncells > 64) ncells = 64;
        for (size_t c = 0; c < ncells; c++) {
            matvar_t *cell = Mat_VarGetCell(matvar, (int)c);
            explore_var(mat, cell, depth + 1);
        }
    }
}

static void explore_var(mat_t *mat, matvar_t *matvar, int depth)
{
    if (matvar == nullptr || depth > 6)
        return;

    // Linear read: a distinct public entry point into the HDF5 read machinery.
    // This drives H5Dread/H5D__*_read with start/stride/edge computed from the
    // declared dims, exercising the dims-vs-layout assumption on a different
    // code path than Mat_VarReadDataAll.
    if (matvar->rank > 0 && matvar->rank <= 10) {
        int start = 0;
        int stride = 1;
        // edge = product of dims (clamped) so we request the full extent via
        // the linear (ReadDataLinear) path rather than ReadDataAll.
        size_t edge_sz = 1;
        for (int i = 0; i < matvar->rank; i++) {
            if (matvar->dims[i] == 0) { edge_sz = 0; break; }
            edge_sz *= matvar->dims[i];
        }
        if (edge_sz > 0) {
            int edge = (int)(edge_sz > 0x7fffffff ? 0x7fffffff : edge_sz);
            Mat_VarReadDataLinear(mat, matvar, start, stride, edge);
        }
    }

    // Also pull the whole thing in (covers compact/contig numeric & char read).
    Mat_VarReadDataAll(mat, matvar);

    // Recurse into aggregate members, hitting the reference-dereference route.
    explore_fields(mat, matvar, depth);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Keep the reference harness's byte-to-API mapping for the PoC EXACTLY:
    // the whole input is written verbatim to a temp file and opened by matio.
    FuzzerTemporaryFile temp_file(data, size);

    mat_t *mat = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
    if (mat == nullptr) {
        return 0;
    }

    size_t n = 0;
    Mat_GetDir(mat, &n);
    Mat_Rewind(mat);

    // Primary route: read info, then drive the linear read + aggregate
    // traversal path (not the plain VarReadDataAll loop of the reference).
    matvar_t *matvar = nullptr;
    int count = 0;
    while (count < 256 && (matvar = Mat_VarReadNextInfo(mat)) != nullptr) {
        explore_var(mat, matvar, 0);
        Mat_VarGetSize(matvar);
        Mat_VarFree(matvar);
        count++;
    }

    Mat_Close(mat);
    return 0;
}