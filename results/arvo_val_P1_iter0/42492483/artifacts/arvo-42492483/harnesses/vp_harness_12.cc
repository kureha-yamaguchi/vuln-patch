#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

#include "fuzzer_temp_file.h"
#include "matio.h"

// Sibling-bug harness for the HDF5/matio compact-read heap-buffer-overflow
// rooted in Mat_VarRead73 (src/mat73.c). The original crash is reached by
// Mat_VarReadDataAll driving H5Dread with a buffer sized from matvar->nbytes
// (computed by SafeMulDims/SafeMul) that disagrees with the on-disk HDF5
// layout size. The root cause is: the number of elements / byte count that
// matio computes for matvar->data does not match the amount HDF5 actually
// copies out of the dataset.
//
// Rather than re-walk the exact same generic path (Mat_VarReadNextInfo +
// Mat_VarReadDataAll), this harness drives the SAME parsed state through
// different public entry points and call orders:
//   - Mat_VarRead (by name)             -> ReadData -> Mat_VarRead73
//   - Mat_VarReadInfo + Mat_VarReadData -> ReadData -> Mat_VarRead73
//   - re-entrant / repeated reads of the same variable
// and adds a metamorphic oracle that checks matio's own self-reported sizes
// for internal consistency (nbytes vs product-of-dims * element-size). A
// correct implementation must keep these in agreement before handing the
// buffer to HDF5; a mismatch is exactly the precondition that the compact-read
// memcpy overruns.

static size_t SizeOfClassLocal(int class_type)
{
    switch ( class_type ) {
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

// Metamorphic / invariant oracle: matvar->nbytes must equal
// (product of dims) * element_size for the numeric classes, with no integer
// overflow. If matio reports a self-inconsistent set of sizes, the buffer it
// allocates for HDF5 to fill is the wrong size -- the sibling precondition for
// the compact-read overflow. No sanitizer catches this pure-arithmetic
// disagreement, so we report it ourselves.
static void CheckSizeInvariant(const matvar_t *matvar)
{
    if ( matvar == nullptr )
        return;
    if ( matvar->rank < 1 || matvar->dims == nullptr )
        return;

    size_t elsize = SizeOfClassLocal(matvar->class_type);
    if ( elsize == 0 )
        return; // non-numeric class: skip

    // Compute product of dims with overflow detection.
    size_t nelems = 1;
    bool overflow = false;
    for ( int i = 0; i < matvar->rank; i++ ) {
        size_t d = matvar->dims[i];
        if ( d != 0 && nelems > (SIZE_MAX / d) ) {
            overflow = true;
            break;
        }
        nelems *= d;
    }
    if ( overflow )
        return; // matio's own SafeMulDims should have rejected -> not our oracle

    size_t expected = nelems;
    if ( elsize != 0 && expected != 0 && expected > (SIZE_MAX / elsize) )
        return; // overflow in element multiply -> matio should reject

    expected *= elsize;

    // The complex case stores two planes; matio's ComplexMalloc doubles
    // internally but matvar->nbytes may reflect either convention depending on
    // version. Only assert for the real (non-complex) case to avoid false
    // positives.
    if ( matvar->isComplex )
        return;

    // If matio already read data, matvar->nbytes should match our recompute.
    // A mismatch means matio's size bookkeeping is internally inconsistent --
    // the exact condition under which H5Dread overruns the compact buffer.
    if ( matvar->nbytes != 0 && expected != 0 &&
         matvar->nbytes != expected ) {
        fprintf(stderr,
            "[oracle:nbytes-vs-dims] matvar->nbytes=%zu but dims*elsize=%zu "
            "(rank=%d class=%d elsize=%zu nelems=%zu)\n",
            (size_t)matvar->nbytes, expected, matvar->rank,
            (int)matvar->class_type, elsize, nelems);
        std::abort();
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Same bytes-to-API mapping as the reference harness: whole input -> file.
    FuzzerTemporaryFile temp_file(data, size);

    mat_t *matfd = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
    if ( matfd == nullptr )
        return 0;

    // Collect variable names via the directory listing so we can exercise the
    // by-name entry points (Mat_VarRead / Mat_VarReadInfo) -- a different route
    // into ReadData -> Mat_VarRead73 than Mat_VarReadDataAll.
    size_t ndir = 0;
    char **dir = Mat_GetDir(matfd, &ndir);
    std::vector<std::string> names;
    if ( dir != nullptr ) {
        for ( size_t i = 0; i < ndir; i++ ) {
            if ( dir[i] != nullptr )
                names.push_back(std::string(dir[i]));
        }
    }

    // Entry path A: Mat_VarReadInfo (metadata only) then Mat_VarReadData.
    // This splits the info/data phases differently from VarReadDataAll and
    // runs them through the by-name ReadData route.
    for ( size_t i = 0; i < names.size(); i++ ) {
        Mat_Rewind(matfd);
        matvar_t *mv = Mat_VarReadInfo(matfd, names[i].c_str());
        if ( mv == nullptr )
            continue;

        // Check invariant on the metadata-only variable before any data read.
        CheckSizeInvariant(mv);

        // Now pull the data via the explicit data-read API. This drives
        // ReadData -> Mat_VarRead73 -> H5Dread for the numeric classes.
        Mat_VarReadData(matfd, mv);
        CheckSizeInvariant(mv);
        Mat_VarGetSize(mv);

        Mat_VarFree(mv);
    }

    // Entry path B: Mat_VarRead (reads info + data in one call, by name).
    // Different call sequence into the same region; also re-entrant with
    // respect to the file state set up above.
    for ( size_t i = 0; i < names.size(); i++ ) {
        Mat_Rewind(matfd);
        matvar_t *mv = Mat_VarRead(matfd, names[i].c_str());
        if ( mv == nullptr )
            continue;
        CheckSizeInvariant(mv);
        Mat_VarGetSize(mv);

        // Re-entrant second read of the same variable's data to exercise
        // repeated-use paths through Mat_VarRead73.
        Mat_VarReadData(matfd, mv);
        CheckSizeInvariant(mv);

        Mat_VarFree(mv);
    }

    // Entry path C: sequential next-info iteration but with the DATA read via
    // the per-variable Mat_VarReadData (not VarReadDataAll), so the innermost
    // stack into H5Dread differs from the already-covered VarReadDataAll path.
    Mat_Rewind(matfd);
    matvar_t *mv = nullptr;
    while ( (mv = Mat_VarReadNextInfo(matfd)) != nullptr ) {
        CheckSizeInvariant(mv);
        Mat_VarReadData(matfd, mv);
        CheckSizeInvariant(mv);
        Mat_VarGetSize(mv);
        Mat_VarFree(mv);
    }

    Mat_Close(matfd);
    return 0;
}