#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <string>
#include <vector>

#include "fuzzer_temp_file.h"
#include "matio.h"

// H2: Mat_H5ReadNextReferenceData
//
// Root cause: Mat_VarRead73 (and its helper Mat_H5ReadNextReferenceData,
// reached from the MAT_C_STRUCT / MAT_C_CELL branch for datasets of HDF5
// object references) sizes matvar->data from the dims it parsed out of the
// HDF5 metadata, then asks H5Dread to transfer the on-disk dataspace's worth
// of bytes into that buffer. When the stored HDF5 layout describes more
// elements than the MATLAB dims imply, the copy in H5VM_memcpyvv reads past
// the dims-sized allocation.
//
// This harness drives the PoC bytes to Mat_Open / Mat_VarRead exactly the way
// the reference harness feeds them (whole file, no prefix, no re-encoding), so
// the seeded PoC lands on the right dialect immediately. Divergence from the
// reference harness:
//   - we use Mat_VarRead (the named-variable reader that goes through ReadData
//     -> Mat_VarRead73 -> Mat_H5ReadNextReferenceData for struct/cell fields of
//     references), a different route into the region than Mat_VarReadNextInfo /
//     Mat_VarReadDataAll;
//   - we must still read variable data to reach H5Dread, but we deliberately
//     steer AWAY from the teardown subsystem that produced the unrelated
//     wild-free SEGV and from the directory-enumeration strlen overflow: we do
//     not iterate the directory with Mat_GetDir, we read exactly one named
//     variable, and we do NOT call Mat_VarFree on the fully-read variable
//     (the library still owns it; freeing the half-initialised struct/cell is
//     the unrelated cleanup defect). Letting it leak keeps the fuzzer on the
//     read-overflow path only.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Need at least the MAT 7.3 / HDF5 signature-sized header to be a plausible
    // v7.3 container; smaller inputs cannot drive the region.
    if (size < 128) {
        return 0;
    }

    FuzzerTemporaryFile temp_file(data, size);

    mat_t *matfd = nullptr;
    // Mat_Open parses the header and (for v7.3) opens the HDF5 container.
    // Wrap in try/catch the way the project tolerates library failures.
    try {
        matfd = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
    } catch (...) {
        return 0;
    }
    if (matfd == nullptr) {
        return 0;
    }

    // Enumerate variable info WITHOUT reading data, so we obtain variable names
    // (needed for the named-variable read path) but do not touch the directory
    // strlen-overflow path via Mat_GetDir, and do not do the generic
    // ReadDataAll + Free loop that led to the unrelated teardown wild-free.
    std::vector<std::string> names;
    try {
        matvar_t *info = nullptr;
        unsigned guard = 0;
        while (guard++ < 64 &&
               (info = Mat_VarReadNextInfo(matfd)) != nullptr) {
            if (info->name != nullptr) {
                names.push_back(std::string(info->name));
            }
            // Free the info-only variable: no data has been read into it yet,
            // so its data/fields pointers are in the clean "info" state and
            // this is the project's documented pattern.
            Mat_VarFree(info);
        }
    } catch (...) {
        Mat_Close(matfd);
        return 0;
    }

    // Rewind so the named read starts from a consistent position.
    try {
        Mat_Rewind(matfd);
    } catch (...) {
        Mat_Close(matfd);
        return 0;
    }

    // Drive the region: read each named variable fully. For a MAT_C_STRUCT /
    // MAT_C_CELL variable whose fields are datasets of HDF5 object references,
    // Mat_VarRead -> ReadData -> Mat_VarRead73 dispatches into
    // Mat_H5ReadNextReferenceData, which sizes the field buffer from dims and
    // then H5Dread's the full on-disk dataset -> the overflow site.
    //
    // We intentionally do NOT free the fully-read variables (they can be
    // half-initialised struct/cell objects whose cleanup triggers an unrelated
    // wild-free); we let them leak and let Mat_Close reclaim the container.
    for (const std::string &nm : names) {
        try {
            matvar_t *mv = Mat_VarRead(matfd, nm.c_str());
            (void)mv;
            // deliberately not freed — see note above.
        } catch (...) {
            break;
        }
    }

    try {
        Mat_Close(matfd);
    } catch (...) {
        // nothing more to do
    }

    return 0;
}