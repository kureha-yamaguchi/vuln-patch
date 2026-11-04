#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <string>
#include <vector>

#include "fuzzer_temp_file.h"
#include "matio.h"

// H1: Mat_VarRead73 (MAT_C_CHAR branch).
//
// Root cause: the MAT v7.3 reader allocates matvar->data from (dims x
// class/data-size) but hands H5Dread a dataset whose on-disk compact/contig
// layout declares a larger extent, so HDF5's read memcpy copies more bytes
// than the destination holds. For the MAT_C_CHAR branch the destination is
// malloc(matvar->nbytes) where nbytes = SafeMulDims(dims) * Mat_SizeOf(
// data_type); no clamp against the dataset's stored layout size.
//
// This harness opens a NEW ROUTE into the region relative to the reference
// harness: instead of the generic Mat_VarReadNextInfo / Mat_VarReadDataAll
// loop, it uses the by-name directory path -- Mat_GetDir() to enumerate every
// variable, then Mat_VarRead(matfd, name) for each -- which drives per-name
// Info-then-Data reads (ReadData -> Mat_VarRead73) and lets char-class
// variables be exercised directly. It also mixes in Mat_VarReadInfo + manual
// Mat_VarReadDataAll on a second pass so struct/cell reference members are
// dereferenced (Mat_H5ReadNextReferenceData), widening coverage of the
// char/reference read branches.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // The PoC is a whole MAT v7.3 (HDF5-backed) file. Keep the reference
    // harness's bytes->API mapping: the raw (data,size) becomes the file.
    if (size < 128)
        return 0;

    FuzzerTemporaryFile temp_file(data, size);

    mat_t *matfd = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
    if (matfd == nullptr)
        return 0;

    // Route 1: enumerate by directory and read each variable BY NAME.
    // Mat_VarRead dispatches through ReadData -> Mat_VarRead73, which is the
    // frame that owns the dims-vs-layout assumption for every class including
    // MAT_C_CHAR. This differs from the reference harness's
    // Mat_VarReadNextInfo streaming walk, so it enters Mat_VarRead73 along the
    // named-open (H5Dopen by hdf5_name) path.
    size_t n = 0;
    char *const *dir = Mat_GetDir(matfd, &n);

    // Snapshot the names: the directory buffer is owned by matfd and some
    // reads can invalidate it, so copy the names we intend to read.
    std::vector<std::string> names;
    if (dir != nullptr) {
        for (size_t i = 0; i < n; ++i) {
            if (dir[i] != nullptr)
                names.push_back(std::string(dir[i]));
        }
    }

    for (size_t i = 0; i < names.size(); ++i) {
        // Mat_VarRead reads info + full data for the named variable; for a
        // char-class variable whose stored layout size exceeds the computed
        // nbytes this is the H1 overflow site.
        matvar_t *v = Mat_VarRead(matfd, names[i].c_str());
        if (v != nullptr) {
            // Touch size accounting so any later divergence is exercised.
            Mat_VarGetSize(v);
            Mat_VarFree(v);
        }
    }

    // Route 2: second pass via Info-then-DataAll on the same names. This
    // exercises the Mat_VarReadInfo -> Mat_VarReadDataAll path (and, for
    // struct/cell fields, the reference-dereference read that reaches
    // Mat_H5ReadNextReferenceData -> Mat_VarRead73), a distinct caller chain
    // from Route 1's Mat_VarRead.
    Mat_Rewind(matfd);
    for (size_t i = 0; i < names.size(); ++i) {
        matvar_t *info = Mat_VarReadInfo(matfd, names[i].c_str());
        if (info == nullptr)
            continue;
        Mat_VarReadDataAll(matfd, info);
        Mat_VarGetSize(info);
        Mat_VarFree(info);
    }

    Mat_Close(matfd);
    return 0;
}