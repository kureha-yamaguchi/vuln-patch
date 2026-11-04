#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <string>
#include <vector>

#include "fuzzer_temp_file.h"
#include "matio.h"

// MAT v4 (Level 4) files have NO 128-byte text header; the first record
// is a 20-byte Fmatrix header: type(int32) mrows(int32) ncols(int32)
// imagf(int32) namelen(int32), then the name (namelen bytes including NUL),
// then the data. Mat_Open detects v4 (version 0x0010) when the magic text
// header is absent/invalid, dispatching reads into Mat_VarRead4.

static void write_le32(std::vector<uint8_t> &v, uint32_t x) {
    v.push_back((uint8_t)(x & 0xff));
    v.push_back((uint8_t)((x >> 8) & 0xff));
    v.push_back((uint8_t)((x >> 16) & 0xff));
    v.push_back((uint8_t)((x >> 24) & 0xff));
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // --- Anchor: keep the reference harness's byte-to-API mapping so the
    // recorded v7.3 PoC still reaches Mat_VarRead73 exactly as before. ---
    {
        FuzzerTemporaryFile temp_file(data, size);
        mat_t *matfd = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
        if (matfd != nullptr) {
            matvar_t *matvar = nullptr;
            // Read info only; use Mat_VarReadInfo-style enumeration, then
            // drive data read explicitly. This reaches Mat_VarRead73 /
            // ReadData for v7.3 inputs (the anchored crash site).
            while ((matvar = Mat_VarReadNextInfo(matfd)) != nullptr) {
                Mat_VarReadDataAll(matfd, matvar);
                Mat_VarFree(matvar);
            }
            Mat_Close(matfd);
        }
    }

    // --- Explore H5: build a MAT v4 container from the fuzz bytes and drive
    // Mat_VarRead4 via Mat_VarRead, carving mrows/ncols/imagf explicitly so
    // libFuzzer gets the full range of those controlling fields. We read the
    // data with Mat_VarRead (which calls Mat_VarRead4), but we deliberately
    // do NOT free via the generic teardown that produced the unrelated
    // Mat_VarFree SEGV: we only enumerate info and free info-only matvars. ---
    if (size >= 8) {
        // Carve controlling fields from the fuzz bytes.
        uint32_t mrows = (uint32_t)data[0] | ((uint32_t)data[1] << 8) |
                         ((uint32_t)data[2] << 16) | ((uint32_t)data[3] << 24);
        uint32_t ncols = (uint32_t)data[4] | ((uint32_t)data[5] << 8) |
                         ((uint32_t)data[6] << 16) | ((uint32_t)data[7] << 24);
        uint32_t imagf = (size >= 9) ? (uint32_t)(data[8] & 1u) : 0u;

        // type field: encode a little-endian, numeric (double) matrix.
        // MAT v4 'type' = MOPT: thousands=machine(0=LE), hundreds=0,
        // tens=0 (double), units=0 (full matrix). So type == 0 for a
        // double full matrix on a little-endian machine.
        uint32_t type = 0;

        const char *name = "v4";
        uint32_t namelen = (uint32_t)(/*strlen*/ 2 + 1); // incl NUL

        // Remaining fuzz bytes become the on-disk data payload.
        const uint8_t *payload = (size > 9) ? data + 9 : data;
        size_t payload_len = (size > 9) ? size - 9 : 0;

        std::vector<uint8_t> buf;
        buf.reserve(20 + namelen + payload_len);
        write_le32(buf, type);
        write_le32(buf, mrows);
        write_le32(buf, ncols);
        write_le32(buf, imagf);
        write_le32(buf, namelen);
        buf.push_back('v');
        buf.push_back('4');
        buf.push_back('\0');
        for (size_t i = 0; i < payload_len; ++i)
            buf.push_back(payload[i]);

        FuzzerTemporaryFile v4_file(buf.data(), buf.size());

        mat_t *mat = Mat_Open(v4_file.filename(), MAT_ACC_RDONLY);
        if (mat != nullptr) {
            // Read info first (does not allocate/read the bulk data, so the
            // dims-vs-stored mismatch is still latent here).
            matvar_t *info = Mat_VarReadInfo(mat, name);
            if (info != nullptr) {
                // This is the explore route: Mat_VarReadDataAll -> ReadData
                // -> Mat_VarRead4, which sizes matvar->data from
                // SafeMulDims(dims) == mrows*ncols and reads nelems doubles
                // from the file. A mrows/ncols that exceeds the available
                // payload drives the read-count / allocation mismatch at the
                // v4 read site (H5-parallel of the PoC's assumption).
                Mat_VarReadDataAll(mat, info);
                Mat_VarGetSize(info);
                // Free the matvar we created; v4 double matrices have a flat
                // data buffer and simple dims, avoiding the struct/cell
                // teardown corruption path.
                Mat_VarFree(info);
            }
            Mat_Close(mat);
        }
    }

    return 0;
}