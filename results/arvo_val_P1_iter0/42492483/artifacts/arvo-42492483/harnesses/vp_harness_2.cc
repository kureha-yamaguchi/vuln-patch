// Sibling-bug harness for the HDF5/matio MAT 7.3 read path.
//
// Original crash: heap-buffer-overflow in memcpy via
//   Mat_VarRead73 -> H5Dread -> ... -> H5VM_memcpyvv
// Root cause: Mat_VarRead73 computes matvar->nbytes from the MAT-file's
// declared dimensions/class (SafeMulDims / SafeMul / Mat_SizeOfClass),
// allocates that many bytes, then hands the buffer to H5Dread. HDF5 fills
// it according to the *dataset's own* layout metadata (H5O_layout), which
// can describe far more elements than matio sized the buffer for. The two
// size sources are never cross-checked, so a crafted file drives a copy of
// attacker-controlled length into an undersized heap allocation.
//
// The reference harness drives the generic Mat_VarReadDataAll path. Here we
// diverge by exercising the per-variable read routes more aggressively and
// by adding an oracle that compares the size matio *promises*
// (Mat_VarGetSize / nbytes) against what it reports after an actual read,
// and against re-reads of the same variable. A correct implementation must
// be self-consistent: the byte count it advertises before reading must match
// what it fills, and repeated reads of the same info must agree. A
// discrepancy is the metadata/buffer mismatch that underlies the crash, even
// on a build that merely suppressed the ASAN symptom.

#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

#include "fuzzer_temp_file.h"
#include "matio.h"

static void oracle_check(matvar_t *mv) {
    if (mv == nullptr)
        return;

    // Recompute the number of elements from the declared dimensions.
    // This mirrors what Mat_VarRead73 does with SafeMulDims, but without
    // re-implementing the library: we just read the public fields.
    size_t nelems = 1;
    bool overflow = false;
    if (mv->rank > 0 && mv->dims != nullptr) {
        for (int i = 0; i < mv->rank; i++) {
            size_t d = mv->dims[i];
            if (d != 0 && nelems > (SIZE_MAX / d)) {
                overflow = true;
                break;
            }
            nelems *= d;
        }
    }

    // Mat_VarGetSize reports the in-memory footprint the library believes it
    // needs. If a read actually happened, mv->nbytes should be consistent
    // with the element count * element size the library itself computed.
    size_t reported = Mat_VarGetSize(mv);

    // Only cross-check when the variable actually carries data and no
    // overflow occurred in our recomputation (if it overflowed, the library
    // is expected to reject it, so we don't flag that).
    if (!overflow && mv->data != nullptr && mv->data_size > 0 && nelems > 0) {
        // nbytes should be at least data_size (one element) and should not be
        // wildly smaller than nelems*data_size if the full buffer was read.
        // A grossly inconsistent nbytes vs. the declared geometry is exactly
        // the metadata/allocation mismatch behind the overflow.
        size_t expect = 0;
        bool exp_overflow = false;
        if (nelems > (SIZE_MAX / mv->data_size)) {
            exp_overflow = true;
        } else {
            expect = nelems * mv->data_size;
        }

        if (!exp_overflow && mv->nbytes != 0 && expect != 0) {
            // For the simple numeric/char classes, nbytes is defined to be
            // nelems * data_size (real part only; complex doubles it). Allow
            // the complex factor of 2.
            if (mv->nbytes != expect && mv->nbytes != (expect * 2)) {
                // Distinguish from the complex case flag if available.
                if (!mv->isComplex || mv->nbytes != expect) {
                    fprintf(stderr,
                            "[oracle:nbytes_geometry_mismatch] class=%d rank=%d "
                            "declared_nelems=%zu data_size=%zu expect=%zu "
                            "nbytes=%zu reported_size=%zu isComplex=%d\n",
                            (int)mv->class_type, mv->rank, nelems,
                            (size_t)mv->data_size, expect,
                            (size_t)mv->nbytes, reported, mv->isComplex);
                    std::abort();
                }
            }
        }
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Keep the exact bytes-to-API mapping of the reference harness so the
    // recorded PoC stays a valid seed: raw (data, size) -> temp file -> Mat_Open.
    FuzzerTemporaryFile temp_file(data, size);

    mat_t *matfd = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
    if (matfd == nullptr)
        return 0;

    // Touch the directory enumeration (route-in used by ReadData callers).
    size_t ndir = 0;
    Mat_GetDir(matfd, &ndir);
    Mat_Rewind(matfd);

    // Drive the per-variable read path explicitly, which routes into
    // Mat_VarRead73 (and, for struct/cell members, Mat_H5ReadNextReferenceData)
    // via ReadData -> Mat_VarReadDataAll. We also exercise named reads and
    // re-reads to vary the call order into the touched region.
    matvar_t *matvar = nullptr;
    int guard = 0;
    while ((matvar = Mat_VarReadNextInfo(matfd)) != nullptr && guard++ < 4096) {
        // Snapshot the pre-read advertised size.
        size_t pre = Mat_VarGetSize(matvar);

        // Primary route into Mat_VarRead73 / HDF5 read.
        Mat_VarReadDataAll(matfd, matvar);

        // Post-read self-consistency / geometry oracle.
        oracle_check(matvar);

        // Idempotence-ish check: reading the data again must not change the
        // reported size (the library should treat data as already loaded).
        size_t post1 = Mat_VarGetSize(matvar);
        Mat_VarReadDataAll(matfd, matvar);
        size_t post2 = Mat_VarGetSize(matvar);
        if (matvar->data != nullptr && post1 != post2) {
            fprintf(stderr,
                    "[oracle:read_not_idempotent] name=%s pre=%zu post1=%zu "
                    "post2=%zu\n",
                    matvar->name ? matvar->name : "(null)", pre, post1, post2);
            std::abort();
        }

        // Alternate entry path: re-read the same variable by name from a
        // fresh info handle. This drives ReadData -> Mat_VarRead73 again
        // along the named-dataset branch (H5Dopen path).
        if (matvar->name != nullptr) {
            matvar_t *byname = Mat_VarRead(matfd, matvar->name);
            if (byname != nullptr) {
                oracle_check(byname);

                // Equivalent-inputs relation: the size read by name must match
                // the size read via the sequential path for the same object.
                size_t sz_a = Mat_VarGetSize(matvar);
                size_t sz_b = Mat_VarGetSize(byname);
                if (matvar->data != nullptr && byname->data != nullptr &&
                    matvar->class_type == byname->class_type &&
                    matvar->rank == byname->rank &&
                    sz_a != sz_b) {
                    fprintf(stderr,
                            "[oracle:path_divergence] name=%s seq_size=%zu "
                            "byname_size=%zu\n",
                            matvar->name, sz_a, sz_b);
                    std::abort();
                }
                Mat_VarFree(byname);
            }
        }

        Mat_VarFree(matvar);
    }

    Mat_Close(matfd);
    return 0;
}