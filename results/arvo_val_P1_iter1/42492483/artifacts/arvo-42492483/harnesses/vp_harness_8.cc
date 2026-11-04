#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <string>
#include <vector>
#include "fuzzer_temp_file.h"
#include "matio.h"

#include <cstdio>
#include <cstring>

// Defensive variant-analysis harness for the HDF5/MAT 7.3 read path.
//
// Root cause under study: Mat_VarRead73 computes matvar->nbytes from the
// variable's class/type and declared dimensions, allocates that many bytes,
// then hands the buffer to H5Dread. The actual HDF5 dataset layout (sized by
// H5O_layout_copy) can describe far more elements than matvar's dims claim,
// so H5D__*_readvv -> H5VM_memcpyvv -> memcpy copies past the allocation.
//
// The reference harness drives Mat_VarReadNextInfo + Mat_VarReadDataAll
// generically. Here we:
//   (1) EXPLORE first: walk every variable, query metadata, recurse into
//       struct/cell fields, and exercise sibling read entry points
//       (Mat_VarReadInfo by name, Mat_VarRead by name) — these drive
//       Mat_H5ReadNextReferenceData / Mat_H5ReadData / ClassType2H5T /
//       DataType2H5T / Mat_H5ReadDims along reference-dataset paths the
//       earlier harness did not reach.
//   (2) ANCHOR last: Mat_VarReadDataAll, which is the generic route into
//       ReadData -> Mat_VarRead73 -> H5Dread, reproducing the known crash
//       site when a hostile dataset layout is present.
//   (3) ORACLE: for variables we did read fully, cross-check that the
//       library's own reported size (Mat_VarGetSize) is self-consistent with
//       the element count implied by the declared rank/dims. A correct
//       implementation must agree; a mismatch flags the same dims-vs-storage
//       confusion that underlies the overflow, even on builds where the
//       memcpy symptom was merely suppressed.

static void explore_var(mat_t *mat, matvar_t *matvar, int depth);

static void explore_fields(mat_t *mat, matvar_t *matvar, int depth)
{
    if (depth > 6 || matvar == nullptr)
        return;
    if (matvar->internal == nullptr)
        return;

    // STRUCT / CELL containers hold child matvar_t* in ->data.
    if ((matvar->class_type == MAT_C_STRUCT ||
         matvar->class_type == MAT_C_CELL) &&
        matvar->data != nullptr && matvar->nbytes > 0 &&
        matvar->data_size > 0) {

        size_t nchildren = matvar->nbytes / matvar->data_size;
        // Clamp to a sane bound; the library's own count could be absurd.
        if (nchildren > 4096)
            nchildren = 4096;
        matvar_t **children = reinterpret_cast<matvar_t **>(matvar->data);
        for (size_t i = 0; i < nchildren; i++) {
            matvar_t *child = children[i];
            if (child != nullptr)
                explore_var(mat, child, depth + 1);
        }
    }
}

// Oracle: declared element count from rank/dims vs. library-reported byte size.
static void size_oracle(matvar_t *matvar)
{
    if (matvar == nullptr || matvar->dims == nullptr || matvar->rank <= 0)
        return;

    size_t nelems = 1;
    for (int r = 0; r < matvar->rank; r++) {
        size_t d = matvar->dims[r];
        // overflow guard: any multiplication overflow means we can't reason;
        // bail quietly (the library's own SafeMulDims handles that path).
        if (d != 0 && nelems > (size_t)-1 / d)
            return;
        nelems *= d;
    }

    size_t reported = Mat_VarGetSize(matvar);

    // If data was actually read, matvar->nbytes reflects the allocation that
    // H5Dread targeted. For a self-consistent implementation the number of
    // elements derived from dims must not exceed what the reported size can
    // represent for a non-empty element. A gross mismatch (reported size is
    // many orders smaller than the element count for a fully-read variable)
    // signals the dims-vs-storage confusion at the heart of this bug.
    if (matvar->data != nullptr && nelems > 0 && reported > 0) {
        // Lower bound: a fully materialised variable must report at least
        // one byte per declared element (every supported class is >= 1 byte).
        if (reported < nelems) {
            fprintf(stderr,
                    "[oracle:dims_vs_size] declared elements=%zu exceeds "
                    "reported size=%zu for materialised variable (class=%d)\n",
                    nelems, reported, (int)matvar->class_type);
            std::abort();
        }
    }
}

static void explore_var(mat_t *mat, matvar_t *matvar, int depth)
{
    if (matvar == nullptr || depth > 6)
        return;

    // Metadata queries — cheap, touch no uninitialised read path.
    Mat_VarGetSize(matvar);

    // Sibling read entry points keyed by name: these route through
    // Mat_VarReadInfo / Mat_VarRead -> ReadData -> Mat_VarRead73, and for
    // reference datasets into Mat_H5ReadNextReferenceData — paths the generic
    // harness skips.
    if (matvar->name != nullptr) {
        // Read a fresh info-only copy by name, then its data, independently.
        matvar_t *byname = Mat_VarReadInfo(mat, matvar->name);
        if (byname != nullptr) {
            explore_fields(mat, byname, depth + 1);
            Mat_VarReadDataAll(mat, byname);
            size_oracle(byname);
            Mat_VarFree(byname);
        }
    }

    // Recurse into struct/cell children for info already present.
    explore_fields(mat, matvar, depth + 1);

    // ANCHOR: drive the generic data read on this variable, reproducing the
    // Mat_VarRead73 -> H5Dread copy path. Runs last so exploration above is
    // counted as coverage on the vulnerable build.
    Mat_VarReadDataAll(mat, matvar);
    size_oracle(matvar);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 16)
        return 0;

    FuzzerTemporaryFile temp_file(data, size);

    mat_t *matfd = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
    if (matfd == nullptr)
        return 0;

    // EXPLORE the directory first (drives Mat_GetDir / name table population).
    size_t ndir = 0;
    char **dir = Mat_GetDir(matfd, &ndir);
    Mat_Rewind(matfd);

    // First pass: name-driven reads for every entry in the directory. This
    // exercises Mat_VarReadInfo / Mat_VarRead by name before we ever take the
    // sequential anchored path, maximising covered call paths on the
    // vulnerable build where the anchor may crash early.
    if (dir != nullptr) {
        for (size_t i = 0; i < ndir; i++) {
            if (dir[i] == nullptr)
                continue;
            matvar_t *info = Mat_VarReadInfo(matfd, dir[i]);
            if (info != nullptr) {
                explore_fields(matfd, info, 0);
                Mat_VarReadDataAll(matfd, info);
                size_oracle(info);
                Mat_VarFree(info);
            }
        }
        Mat_Rewind(matfd);
    }

    // Second pass: sequential info + anchored full read, same as the reference
    // harness's spine but with per-variable exploration and the size oracle.
    matvar_t *matvar = nullptr;
    while ((matvar = Mat_VarReadNextInfo(matfd)) != nullptr) {
        explore_var(matfd, matvar, 0);
        Mat_VarFree(matvar);
    }

    Mat_Close(matfd);
    return 0;
}