#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <string>
#include <vector>

#include "fuzzer_temp_file.h"
#include "matio.h"

// Build a minimal MAT v4 (Level 4) container.
// v4 Fmatrix header: int32 type, int32 mrows, int32 ncols, int32 imagf, int32 namelen
// 'type' = MOPT: thousands=endian(0=native LE), hundreds=0, tens=class, ones=matrix-type
//   tens: 0 = double. ones: 0 = full/numeric matrix.
// Followed by name (namelen bytes incl. NUL) then data (mrows*ncols doubles [+ imag]).
static void put_i32(std::vector<uint8_t> &v, int32_t x) {
    v.push_back((uint8_t)(x & 0xff));
    v.push_back((uint8_t)((x >> 8) & 0xff));
    v.push_back((uint8_t)((x >> 16) & 0xff));
    v.push_back((uint8_t)((x >> 24) & 0xff));
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // ---- ANCHOR: feed PoC bytes to the API exactly as the reference harness does ----
    {
        FuzzerTemporaryFile temp_file(data, size);

        mat_t *matfd = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
        if (matfd != nullptr) {
            size_t n = 0;
            Mat_GetDir(matfd, &n);
            Mat_Rewind(matfd);

            matvar_t *matvar = nullptr;
            while ((matvar = Mat_VarReadNextInfo(matfd)) != nullptr) {
                Mat_VarReadDataAll(matfd, matvar);
                Mat_VarGetSize(matvar);
                Mat_VarFree(matvar);
            }

            Mat_Close(matfd);
        }
    }

    // ---- EXPLORE: construct a MAT v4 container and route through Mat_VarRead4 ----
    // Carve the controlling fields (mrows / ncols / imagf) explicitly from the
    // fuzz bytes and give libFuzzer the whole range (no clamping) so that the
    // declared dims can disagree with the actually-present data bytes -- the
    // same dims-vs-stored-size assumption Mat_VarRead4 makes via SafeMulDims.
    if (size < 12)
        return 0;

    // Attacker-controlled header fields.
    int32_t mrows = (int32_t)((uint32_t)data[0] |
                              ((uint32_t)data[1] << 8) |
                              ((uint32_t)data[2] << 16) |
                              ((uint32_t)data[3] << 24));
    int32_t ncols = (int32_t)((uint32_t)data[4] |
                              ((uint32_t)data[5] << 8) |
                              ((uint32_t)data[6] << 16) |
                              ((uint32_t)data[7] << 24));
    int32_t imagf = (int32_t)(data[8] & 0x1);

    // 'type' low byte selects class/format; keep high bytes sane so the v4
    // reader accepts the matrix as a double full matrix but let the mut vary
    // the exact class via a carved byte.
    int32_t tens = (int32_t)(data[9] % 6);   // 0..5 class codes
    int32_t type = tens * 10;                 // LE, numeric full matrix

    std::vector<uint8_t> buf;
    buf.reserve(size + 64);

    // Fmatrix header.
    put_i32(buf, type);
    put_i32(buf, mrows);
    put_i32(buf, ncols);
    put_i32(buf, imagf);

    // Variable name: short fixed name + NUL.
    static const char name[] = "v";
    int32_t namelen = (int32_t)sizeof(name); // includes NUL
    put_i32(buf, namelen);
    buf.insert(buf.end(), name, name + sizeof(name));

    // Data payload: the remainder of the fuzz input, verbatim. Deliberately NOT
    // sized to mrows*ncols -- that mismatch is the point of this harness.
    const uint8_t *payload = data + 10;
    size_t payload_len = size - 10;
    buf.insert(buf.end(), payload, payload + payload_len);

    FuzzerTemporaryFile v4_file(buf.data(), buf.size());

    mat_t *v4fd = Mat_Open(v4_file.filename(), MAT_ACC_RDONLY);
    if (v4fd == nullptr)
        return 0;

    // Verify the library actually took the v4 branch; only then drive the read.
    if (Mat_GetVersion(v4fd) != MAT_FT_MAT4) {
        Mat_Close(v4fd);
        return 0;
    }

    // Drive Mat_VarReadInfo + Mat_VarReadDataAll, which route into Mat_VarRead4.
    // We intentionally avoid calling Mat_VarFree on this path to stay clear of
    // the unrelated teardown SEGV; Mat_Close releases what the library owns.
    matvar_t *v4var = Mat_VarReadNextInfo(v4fd);
    if (v4var != nullptr) {
        Mat_VarReadDataAll(v4fd, v4var);
    }

    Mat_Close(v4fd);

    return 0;
}