#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <string>
#include <vector>
#include "fuzzer_temp_file.h"
#include "matio.h"

// Sibling-bug probe for the HDF5/matio compact-read heap-buffer-overflow.
//
// Root cause (from the crash report): Mat_VarRead73 computes matvar->nbytes
// from the variable's declared class/dims via SafeMulDims/SafeMul, allocates a
// buffer of that size, and then hands the buffer to H5Dread/H5D__read. HDF5
// internally sizes the copy from the *dataset's own* layout metadata
// (H5O_layout_copy) rather than from the caller's buffer, so a MAT file whose
// declared matvar geometry disagrees with the stored HDF5 layout drives
// memcpy past the end of matvar->data.
//
// The anchored (already-found) path reaches that memcpy through
// Mat_VarReadDataAll -> ReadData -> Mat_VarRead73. To add evidence we drive the
// SAME parsed state through DIFFERENT public entry points that also funnel into
// Mat_VarRead73 (via ReadData): the linear-index / slab readers
// Mat_VarReadDataLinear and Mat_VarReadData, plus repeated reads of the same
// variable. These exercise distinct call orderings into the vulnerable region
// and may surface a sibling fault (e.g. a different innermost frame or a
// double-read inconsistency) that the single Mat_VarReadDataAll path does not.
//
// We also add a non-sanitizer oracle: after a successful full read, the number
// of bytes the library claims it has (Mat_VarGetSize / nbytes vs. the geometry
// recomputed from rank*dims*data_size) must be self-consistent. A mismatch
// signals exactly the declared-geometry-vs-stored-layout divergence that is the
// root cause of the overflow, even on a build that merely clamps the memcpy.

static size_t elem_size_for_class(int ct) {
    switch (ct) {
        case MAT_C_DOUBLE: return 8;
        case MAT_C_SINGLE: return 4;
        case MAT_C_INT64:
        case MAT_C_UINT64: return 8;
        case MAT_C_INT32:
        case MAT_C_UINT32: return 4;
        case MAT_C_INT16:
        case MAT_C_UINT16: return 2;
        case MAT_C_INT8:
        case MAT_C_UINT8:  return 1;
        default: return 0;
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    FuzzerTemporaryFile temp_file(data, size);

    mat_t *matfd = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
    if (matfd == nullptr)
        return 0;

    size_t ndir = 0;
    Mat_GetDir(matfd, &ndir);
    Mat_Rewind(matfd);

    // Use one carved byte to pick which alternate entry path we exercise first,
    // so mutations of the PoC fan out across sibling readers.
    unsigned mode = (size > 0) ? (data[0] % 4u) : 0u;

    matvar_t *matvar = nullptr;
    while ((matvar = Mat_VarReadNextInfo(matfd)) != nullptr) {

        // --- EXPLORE BEFORE ANCHOR ---
        // Drive the same info-only matvar through alternate public readers that
        // route into ReadData -> Mat_VarRead73 along paths the generic
        // Mat_VarReadDataAll harness does not take. These operate on a fresh
        // info struct (data not yet loaded), matching the geometry the file
        // declares, and so interrogate the same root-cause assumption.

        // Build a small, geometry-derived start/stride/edge/index set.
        int rank = matvar->rank;
        if (rank < 1) rank = 1;

        std::vector<int> start(rank, 0);
        std::vector<int> stride(rank, 1);
        std::vector<int> edge(rank, 1);
        for (int i = 0; i < matvar->rank && i < rank; i++) {
            size_t d = matvar->dims ? matvar->dims[i] : 0;
            // Request at most the declared extent; the overflow comes from the
            // library trusting its own layout, not from us over-requesting.
            edge[i] = (d > 0) ? (int)(d > 4 ? 4 : d) : 1;
        }

        switch (mode) {
            case 1: {
                // Hyperslab read into a new info struct.
                Mat_VarReadData(matfd, matvar, start.data(),
                                stride.data(), edge.data());
                break;
            }
            case 2: {
                // Linear-index read: a distinct internal code path that also
                // ends up in ReadData/Mat_VarRead73 for the element fetch.
                int lstart = 0, lstride = 1, ledge = 1;
                if (matvar->rank > 0 && matvar->dims && matvar->dims[0] > 0) {
                    size_t d0 = matvar->dims[0];
                    ledge = (int)(d0 > 8 ? 8 : d0);
                }
                Mat_VarReadDataLinear(matfd, matvar, lstart, lstride, ledge);
                break;
            }
            case 3: {
                // Read the full data twice via the same variable. A re-entrant
                // read of an already-populated matvar exercises the allocate /
                // re-read ordering differently than a single pass.
                Mat_VarReadDataAll(matfd, matvar);
                Mat_VarReadDataAll(matfd, matvar);
                break;
            }
            default:
                break;
        }

        // --- ANCHOR ---
        // Reproduce the original call path. On the vulnerable build the PoC
        // crashes here; on a fixed build this returns and the oracle runs.
        Mat_VarReadDataAll(matfd, matvar);

        // --- NON-SANITIZER ORACLE ---
        // If the full read succeeded and produced data, the byte count the
        // library reports must agree with the geometry it exposes. The root
        // cause is a disagreement between declared geometry and the memory the
        // read actually filled; a fix that merely clamps the copy would leave
        // nbytes/dims inconsistent, which we catch here.
        if (matvar->data != nullptr && matvar->nbytes > 0) {
            size_t es = elem_size_for_class(matvar->class_type);
            if (es != 0) {
                size_t geom = es;
                int ok = 1;
                for (int i = 0; i < matvar->rank; i++) {
                    size_t d = matvar->dims ? matvar->dims[i] : 0;
                    if (d != 0 && geom > (size_t)-1 / d) { ok = 0; break; }
                    geom *= (d == 0 ? 0 : d);
                }
                if (ok && !matvar->isComplex && geom != 0) {
                    // nbytes should equal the geometry-derived size for a
                    // simple (non-complex) numeric array.
                    if (matvar->nbytes != geom) {
                        fprintf(stderr,
                            "[oracle:nbytes_geom_mismatch] class=%d nbytes=%zu "
                            "geom=%zu rank=%d\n",
                            (int)matvar->class_type,
                            (size_t)matvar->nbytes, geom, matvar->rank);
                        std::abort();
                    }
                }
            }
        }

        Mat_VarGetSize(matvar);
        Mat_VarFree(matvar);
    }

    Mat_Close(matfd);
    return 0;
}