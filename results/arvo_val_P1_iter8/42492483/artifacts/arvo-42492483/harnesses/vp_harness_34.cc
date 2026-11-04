#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <string>
#include <vector>

#include "fuzzer_temp_file.h"
#include "matio.h"

// H8-region sibling probe: drive the MAT v7.3 (HDF5) read path through
// Mat_VarReadInfo + Mat_VarReadData / Mat_VarReadDataAll (a route the
// accepted set's Mat_VarReadNextInfo loop does not take), and cross-check
// the dims-derived element count against the library's own nbytes/data_size.
//
// Root cause under test: Mat_VarRead73 sizes matvar->data from dims
// (SafeMulDims * data_size) but asks HDF5 to transfer the on-disk
// dataspace's bytes; a mismatch overflows the buffer. The oracle below
// asserts the relation any correct implementation must keep:
//     nbytes == nelems(dims) * data_size   (modulo complex doubling)
// which a fix that reconciles dims with the HDF5 layout would preserve.

static int g_dummy_init = 0;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 16)
        return 0;

    // Keep the PoC bytes-to-API mapping: the whole buffer IS the MAT file.
    FuzzerTemporaryFile temp_file(data, size);

    mat_t *matfd = nullptr;
    try {
        matfd = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
    } catch (...) {
        return 0;
    }
    if (matfd == nullptr)
        return 0;

    // New route: query the directory / version first, then read variables
    // by name via Mat_VarReadInfo (metadata) and selectively pull data with
    // Mat_VarReadData (hyperslab read) or Mat_VarReadDataAll (full read).
    try {
        (void)Mat_GetVersion(matfd);
    } catch (...) {
    }

    size_t ndir = 0;
    char **dir = nullptr;
    try {
        dir = Mat_GetDir(matfd, &ndir);
    } catch (...) {
        try { Mat_Close(matfd); } catch (...) {}
        return 0;
    }

    // Carve a selector from the first bytes to decide, per run, whether to
    // take the partial-read branch or the full-read branch; let the fuzzer
    // own this choice so both cross the dims/HDF5 boundary.
    const uint8_t selector = data[0];

    if (dir != nullptr && ndir > 0) {
        for (size_t idx = 0; idx < ndir; ++idx) {
            const char *name = dir[idx];
            if (name == nullptr)
                continue;

            matvar_t *info = nullptr;
            try {
                info = Mat_VarReadInfo(matfd, name);
            } catch (...) {
                info = nullptr;
            }
            if (info == nullptr)
                continue;

            // Metamorphic / consistency oracle on the metadata the library
            // derived, BEFORE any bulk transfer happens. This stays in the
            // root-cause region (dims vs stored size) and avoids the
            // Mat_VarPrint table-index path entirely.
            if (info->rank > 0 && info->dims != nullptr) {
                size_t nelems = 1;
                int overflow = 0;
                try {
                    overflow = SafeMulDims(info, &nelems);
                } catch (...) {
                    overflow = 1;
                }
                if (!overflow && info->data_size != 0 && info->nbytes != 0) {
                    // Expected byte count from dims; complex arrays store two
                    // split planes, so nbytes may legitimately be doubled.
                    size_t expect = nelems * info->data_size;
                    size_t got = info->nbytes;
                    int ok = (got == expect);
                    if (!ok && info->isComplex) {
                        ok = (got == expect * 2);
                    }
                    // Only flag when neither relation holds and no integer
                    // multiplication overflow could explain it. This is a
                    // relation true of any correct implementation: the
                    // allocation the read will fill (nbytes) must match the
                    // declared dimensions, or the subsequent H5Dread will
                    // transfer a different count than was allocated.
                    if (!ok && expect != 0 &&
                        expect / info->data_size == nelems) {
                        fprintf(stderr,
                                "[oracle:dims_nbytes_mismatch] "
                                "nelems=%zu data_size=%zu expect=%zu "
                                "nbytes=%zu complex=%d class=%d type=%d\n",
                                nelems, (size_t)info->data_size, expect, got,
                                info->isComplex, (int)info->class_type,
                                (int)info->data_type);
                        std::abort();
                    }
                }
            }

            // Now actually drive the HDF5 read path, which is where the
            // dims-sized allocation gets filled by H5Dread/H5VM_memcpyvv.
            // Alternate between a sliced read (Mat_VarReadData) and the full
            // read (Mat_VarReadDataAll) so the fuzzer explores both counts.
            if ((selector & 1u) && info->rank > 0 && info->dims != nullptr) {
                std::vector<int> start(info->rank, 0);
                std::vector<int> stride(info->rank, 1);
                std::vector<int> edge(info->rank, 1);
                for (int k = 0; k < info->rank; ++k) {
                    // Request the full declared extent in each dimension so
                    // the slice equals the whole dataset; this routes through
                    // the same gather/scatter transfer as the PoC.
                    size_t d = info->dims[k];
                    if (d == 0) { edge[k] = 0; }
                    else if (d > 0x7fffffffu) { edge[k] = 0x7fffffff; }
                    else { edge[k] = (int)d; }
                }
                try {
                    (void)Mat_VarReadData(matfd, info, start.data(),
                                          stride.data(), edge.data());
                } catch (...) {
                    // library threw; mirror the reference target's behaviour
                    try { Mat_VarFree(info); } catch (...) {}
                    try { Mat_Close(matfd); } catch (...) {}
                    return 0;
                }
            } else {
                try {
                    (void)Mat_VarReadDataAll(matfd, info);
                } catch (...) {
                    try { Mat_VarFree(info); } catch (...) {}
                    try { Mat_Close(matfd); } catch (...) {}
                    return 0;
                }
            }

            try {
                (void)Mat_VarGetSize(info);
            } catch (...) {
            }

            try {
                Mat_VarFree(info);
            } catch (...) {
            }
        }
    }

    try {
        Mat_Close(matfd);
    } catch (...) {
    }

    (void)g_dummy_init;
    return 0;
}