#include<cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "fuzzer_temp_file.h"
#include "matio.h"

// This harness opens a NEW ROUTE into the Mat_H5ReadGroupInfo /
// Mat_H5ReadNextReferenceData region by driving the fuzzed MAT file through
// the public Mat_VarRead() entry point (which forces a full info+data read of
// every top-level variable) rather than the Mat_VarReadNextInfo/
// Mat_VarReadDataAll pair used by the reference harness.
//
// Mat_VarRead() internally re-opens the variable, re-parses group/field info
// (Mat_H5ReadGroupInfo -> the patched calloc/malloc site) and recurses into
// Mat_H5ReadNextReferenceData for reference datasets of structs/cells. That is
// a distinct call order into the touched region: the patch only hardened the
// allocation in Mat_H5ReadGroupInfo, but the sibling logic in
// Mat_H5ReadNextReferenceData that walks matvar->data as matvar_t** still
// trusts the (possibly short / inconsistent) allocation.
//
// We also recurse into struct/cell members via the public struct-field and
// cell accessors so that nested reference data is actually dereferenced.

static void explore_variable(mat_t *mat, matvar_t *matvar, int depth);

static void explore_children(mat_t *mat, matvar_t *matvar, int depth)
{
    if (matvar == nullptr || depth > 6)
        return;

    if (matvar->class_type == MAT_C_STRUCT) {
        unsigned nfields = Mat_VarGetNumberOfFields(matvar);
        /* total struct elements may be > 1; probe a bounded number */
        for (unsigned f = 0; f < nfields && f < 64; f++) {
            matvar_t *field = Mat_VarGetStructFieldByIndex(matvar, f, 0);
            explore_variable(mat, field, depth + 1);
        }
    } else if (matvar->class_type == MAT_C_CELL) {
        for (int i = 0; i < 64; i++) {
            matvar_t *cell = Mat_VarGetCell(matvar, i);
            if (cell == nullptr)
                break;
            explore_variable(mat, cell, depth + 1);
        }
    }
}

static void explore_variable(mat_t *mat, matvar_t *matvar, int depth)
{
    if (matvar == nullptr || depth > 6)
        return;

    /* Force a full read of this variable's data; for v7.3 structs/cells this
       drives Mat_VarRead73 -> Mat_H5ReadNextReferenceData over the data that
       Mat_H5ReadGroupInfo allocated. */
    Mat_VarReadDataAll(mat, matvar);
    Mat_VarGetSize(matvar);

    explore_children(mat, matvar, depth);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    FuzzerTemporaryFile temp_file(data, size);

    mat_t *mat = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
    if (mat == nullptr)
        return 0;

    size_t n = 0;
    char **dir = Mat_GetDir(mat, &n);

    if (dir != nullptr && n > 0) {
        /* Route A: read each named variable fully via the public Mat_VarRead,
           a different entry than the reference harness. */
        for (size_t i = 0; i < n && i < 256; i++) {
            if (dir[i] == nullptr)
                continue;
            matvar_t *matvar = Mat_VarRead(mat, dir[i]);
            if (matvar == nullptr)
                continue;
            explore_children(mat, matvar, 0);
            Mat_VarGetSize(matvar);
            Mat_VarFree(matvar);
        }
    }

    /* Route B: info-first walk, then deep data read + recursion into
       struct/cell members, so nested reference data is dereferenced. */
    Mat_Rewind(mat);
    matvar_t *matvar = nullptr;
    int guard = 0;
    while ((matvar = Mat_VarReadNextInfo(mat)) != nullptr && guard++ < 512) {
        explore_variable(mat, matvar, 0);
        Mat_VarFree(matvar);
    }

    Mat_Close(mat);
    return 0;
}