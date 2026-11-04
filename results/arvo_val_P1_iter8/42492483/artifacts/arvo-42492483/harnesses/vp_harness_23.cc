#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <string>
#include <vector>
#include "fuzzer_temp_file.h"
#include "matio.h"

// Build a MAT v4 (Level 4) binary file and drive it through the public
// Mat_Open / Mat_VarRead path, which for version 0x0010 dispatches into
// Mat_VarRead4. That function sizes its allocation from mrows*ncols (via
// SafeMulDims) and then reads mrows*ncols elements from the file, trusting the
// header counts against the actual stored data -- the same dims-vs-stored
// assumption as the original HDF5 crash, in the v4 sibling site.

static void put_i32(std::vector<uint8_t> &buf, uint32_t v) {
    buf.push_back((uint8_t)(v & 0xff));
    buf.push_back((uint8_t)((v >> 8) & 0xff));
    buf.push_back((uint8_t)((v >> 16) & 0xff));
    buf.push_back((uint8_t)((v >> 24) & 0xff));
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Carve the controlling header fields explicitly from the fuzz bytes.
    // Need at least: type(4) mrows(4) ncols(4) imagf(4) + some payload room.
    if (size < 20)
        return 0;

    // MAT v4 "type" (MOPT): format*1000 + matrix-type. We keep the format /
    // endian / precision low bytes in a controllable but sane range so the
    // library accepts it, while handing mrows/ncols/imagf fully to the fuzzer.
    uint32_t raw_type =
        (uint32_t)data[0] | ((uint32_t)data[1] << 8) |
        ((uint32_t)data[2] << 16) | ((uint32_t)data[3] << 24);

    // Mat_VarReadInfo4 decodes type as: M (thousands) = endian,
    // T (ones) = matrix class, P (tens) = precision, O (hundreds) = 0.
    // Constrain to a plausible little-endian numeric/char matrix so the
    // dispatch reaches Mat_VarRead4, but let a few bits vary from the input.
    int T = raw_type % 5;        // 0=full,1=text,2=sparse,3=? ,4=?
    int P = (raw_type / 10) % 5; // precision: 0=double,1=single,2=int32,...
    int O = 0;
    int M = 0;                   // little-endian
    int32_t type = M * 1000 + O * 100 + P * 10 + T;

    // mrows / ncols / imagf come straight from the fuzzer -- do NOT clamp them,
    // so a header claiming more elements than the stored payload reaches the
    // read-past-buffer condition in Mat_VarRead4.
    int32_t mrows =
        (int32_t)((uint32_t)data[4] | ((uint32_t)data[5] << 8) |
                  ((uint32_t)data[6] << 16) | ((uint32_t)data[7] << 24));
    int32_t ncols =
        (int32_t)((uint32_t)data[8] | ((uint32_t)data[9] << 8) |
                  ((uint32_t)data[10] << 16) | ((uint32_t)data[11] << 24));
    int32_t imagf =
        (int32_t)((uint32_t)data[12] | ((uint32_t)data[13] << 8) |
                  ((uint32_t)data[14] << 16) | ((uint32_t)data[15] << 24));

    // Keep mrows/ncols non-negative-ish but still large enough to overflow;
    // negative values just get rejected. Mask the top bit to avoid trivially
    // huge allocations that only OOM, but still allow big-vs-small mismatches.
    mrows = (int32_t)((uint32_t)mrows & 0x00ffffff);
    ncols = (int32_t)((uint32_t)ncols & 0x000000ff);
    imagf = imagf & 1;

    // name length: carve a small value, name must be NUL-terminated per v4.
    uint8_t namelen_raw = data[16];
    uint32_t namelen = (namelen_raw % 8) + 1; // 1..8 including NUL

    std::vector<uint8_t> buf;
    buf.reserve(size + 32);

    put_i32(buf, (uint32_t)type);
    put_i32(buf, (uint32_t)mrows);
    put_i32(buf, (uint32_t)ncols);
    put_i32(buf, (uint32_t)imagf);
    put_i32(buf, namelen);

    // Variable name, NUL-terminated, within namelen.
    for (uint32_t i = 0; i + 1 < namelen; i++) {
        uint8_t c = 'a' + (i & 7);
        buf.push_back(c);
    }
    buf.push_back(0);

    // The rest of the fuzz input is the raw data payload. The header may claim
    // far more elements than this provides -- that mismatch is the whole point.
    const uint8_t *payload = data + 17;
    size_t payload_len = size - 17;
    buf.insert(buf.end(), payload, payload + payload_len);

    FuzzerTemporaryFile temp_file(buf.data(), buf.size());

    mat_t *matfd = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
    if (matfd == nullptr)
        return 0;

    // Route in through Mat_VarRead -> ReadData -> Mat_VarRead4. This is a
    // different entry path than the reference harness's VarReadNextInfo loop:
    // Mat_VarRead reads info AND data in one call, exercising the v4 reader
    // directly. Loop over all variables the directory exposes.
    size_t ndir = 0;
    char **dir = Mat_GetDir(matfd, &ndir);
    if (dir != nullptr && ndir > 0) {
        for (size_t i = 0; i < ndir; i++) {
            if (dir[i] == nullptr)
                continue;
            matvar_t *mv = Mat_VarRead(matfd, dir[i]);
            if (mv != nullptr) {
                // Touch the parsed result so size computation runs too.
                Mat_VarGetSize(mv);
                Mat_VarFree(mv);
            }
        }
    }

    // Also drive the sequential read path, which likewise funnels v4 variables
    // through ReadData/Mat_VarRead4, to vary the carved header under mutation.
    Mat_Rewind(matfd);
    matvar_t *mv2 = nullptr;
    int guard = 0;
    while (guard++ < 64 && (mv2 = Mat_VarReadNext(matfd)) != nullptr) {
        Mat_VarGetSize(mv2);
        Mat_VarFree(mv2);
    }

    Mat_Close(matfd);
    return 0;
}