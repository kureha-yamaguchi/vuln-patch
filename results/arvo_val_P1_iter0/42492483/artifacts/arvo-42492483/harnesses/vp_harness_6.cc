#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

#include "fuzzer_temp_file.h"
#include "matio.h"

// Sibling-bug harness for the HDF5/matio MAT 7.3 read path.
//
// Root cause (from the crash report): Mat_VarRead73 computes matvar->nbytes
// from the *declared* dimensions/class (SafeMulDims/SafeMul) and allocates a
// buffer of that size, then hands H5Dread the dataset which reads according to
// the HDF5 layout metadata (H5O_layout_copy-sized storage). When the declared
// matvar metadata and the actual HDF5 dataset layout disagree, memcpy inside
// H5VM_memcpyvv over-reads. The faulting size (201326594 bytes) is a huge value
// that came from inconsistent metadata, not the allocation.
//
// The already-covered path reaches the crash through:
//     Mat_VarReadNextInfo -> Mat_VarReadDataAll -> Mat_VarRead73.
//
// This harness instead drives the SAME input shape through DIFFERENT public
// entry points into the identical region, so the stack to the fault differs:
//   - Mat_VarReadInfo(name) then Mat_VarReadData (named lookup route-in),
//   - Mat_VarRead(name) (combined read, a distinct call sequence),
//   - Mat_VarReadNext (full read of next variable, not just Info+DataAll),
// each of which lands in ReadData -> Mat_VarRead73.
//
// It also adds a metadata-consistency ORACLE that fires where no sanitizer
// does: for any successfully read variable, the number of bytes implied by its
// own declared rank/dims/class must agree with matvar->nbytes. A fix that only
// suppresses the memcpy symptom but still exposes inconsistent metadata to the
// caller is caught here.

static int oracle_check_consistency(matvar_t *matvar) {
    if (matvar == nullptr)
        return 0;
    if (matvar->rank < 0 || matvar->rank > 64)
        return 0;
    if (matvar->dims == nullptr)
        return 0;

    // Recompute element count from declared dims with overflow guards.
    size_t nelems = 1;
    for (int i = 0; i < matvar->rank; i++) {
        size_t d = matvar->dims[i];
        if (d != 0 && nelems > (size_t)-1 / d) {
            // Declared dims overflow size_t -> cannot reason, skip.
            return 0;
        }
        nelems *= d;
    }

    // data_size should be the per-element byte size the library chose.
    size_t data_size = matvar->data_size;
    if (data_size == 0)
        return 0;

    // Expected total bytes according to declared metadata.
    if (nelems != 0 && data_size > (size_t)-1 / nelems) {
        // Overflow in expected -> cannot compare safely, skip.
        return 0;
    }
    size_t expected = nelems * data_size;

    // Complex storage holds two planes; allow either interpretation.
    size_t expected_complex = 0;
    bool complex_overflow = false;
    if (expected > (size_t)-1 / 2) {
        complex_overflow = true;
    } else {
        expected_complex = expected * 2;
    }

    // Only assert when the library actually populated data of nonzero size,
    // i.e. a read happened and nbytes was committed.
    if (matvar->nbytes == 0 || matvar->data == nullptr)
        return 0;

    if (matvar->nbytes == expected)
        return 0;
    if (!complex_overflow && matvar->nbytes == expected_complex)
        return 0;

    // The committed nbytes disagrees with what the declared metadata implies.
    // Any correct implementation keeps these in lockstep; a mismatch is exactly
    // the inconsistency that drives the over-read in the H5Dread path.
    fprintf(stderr,
            "[oracle:nbytes_vs_dims] nbytes=%zu expected=%zu "
            "(nelems=%zu data_size=%zu rank=%d isComplex=%d)\n",
            matvar->nbytes, expected, nelems, data_size,
            matvar->rank, matvar->isComplex);
    std::abort();
    return 1;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Same bytes-to-API mapping as the reference harness: raw bytes -> temp file.
    FuzzerTemporaryFile temp_file(data, size);

    // --- Route A: enumerate by name, then force a FULL read through the
    //     named lookup path (Mat_VarReadInfo -> Mat_VarReadData). This enters
    //     ReadData -> Mat_VarRead73 by a different call sequence than
    //     VarReadNextInfo + VarReadDataAll. ---
    {
        mat_t *matfd = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
        if (matfd != nullptr) {
            // Collect directory names.
            size_t n = 0;
            char **dir = Mat_GetDir(matfd, &n);
            if (dir != nullptr) {
                for (size_t i = 0; i < n; i++) {
                    if (dir[i] == nullptr)
                        continue;
                    // Named info read.
                    matvar_t *info = Mat_VarReadInfo(matfd, dir[i]);
                    if (info != nullptr) {
                        // Pull data via the named data-read path.
                        Mat_VarReadData(matfd, info);
                        oracle_check_consistency(info);
                        Mat_VarGetSize(info);
                        Mat_VarFree(info);
                    }
                }
            }
            Mat_Close(matfd);
        }
    }

    // --- Route B: combined Mat_VarRead(name) (reads info + data in one call),
    //     a distinct entry sequence into the same region. ---
    {
        mat_t *matfd = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
        if (matfd != nullptr) {
            size_t n = 0;
            char **dir = Mat_GetDir(matfd, &n);
            if (dir != nullptr) {
                for (size_t i = 0; i < n; i++) {
                    if (dir[i] == nullptr)
                        continue;
                    matvar_t *mv = Mat_VarRead(matfd, dir[i]);
                    if (mv != nullptr) {
                        oracle_check_consistency(mv);
                        Mat_VarGetSize(mv);
                        Mat_VarFree(mv);
                    }
                }
            }
            Mat_Close(matfd);
        }
    }

    // --- Route C: sequential full read via Mat_VarReadNext (not the
    //     Info+DataAll split the reference harness used). Different internal
    //     bookkeeping, same Mat_VarRead73 region. ---
    {
        mat_t *matfd = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
        if (matfd != nullptr) {
            Mat_Rewind(matfd);
            matvar_t *mv = nullptr;
            unsigned guard = 0;
            while ((mv = Mat_VarReadNext(matfd)) != nullptr && guard < 4096) {
                oracle_check_consistency(mv);
                Mat_VarGetSize(mv);
                Mat_VarFree(mv);
                guard++;
            }
            Mat_Close(matfd);
        }
    }

    return 0;
}