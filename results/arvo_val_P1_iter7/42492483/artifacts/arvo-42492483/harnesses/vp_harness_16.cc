#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <string>
#include <vector>

#include "fuzzer_temp_file.h"
#include "matio.h"

// H4: Mat_VarRead4 (MAT4 / version 0x0010).
//
// Route: Mat_Open(MAT4 buffer) -> Mat_VarReadNext -> ReadData -> Mat_VarRead4.
//
// Root cause (shared with Mat_VarRead73): the reader trusts the dimensions
// (mrows/ncols) it reads from the matrix header to agree with the actual
// backing data stream. It computes nelems = SafeMulDims() from those declared
// dims, mallocs nbytes = nelems*data_size, then calls ReadDoubleData(...,nelems)
// into that buffer. If mrows*ncols disagree with the real payload length, the
// read indexes past / short of what the file actually holds.
//
// We build a real MAT4 ("level 4") container in the harness: a Fmatrix header
// (type, mrows, ncols, imagf, namelen) followed by the variable name and a
// (deliberately short / mismatched) data payload. The fuzzer controls the
// header integer fields, so mrows/ncols are given to it in full range.
//
// To avoid the unrelated MAT4 teardown SEGV in Mat_VarFree when a read fails,
// we read the variable's *info* only via Mat_VarReadNextInfo, then drive the
// data read with Mat_VarReadDataAll, and only Mat_VarFree what the library
// returned to us (the documented ownership). We keep the container well-formed
// enough that the var is fully constructed before the read, so the half-init
// cleanup path is not the one exercised.

// A MAT4 / "level 4" file is detected by Mat_Open heuristically: it has NO
// 128-byte textual MATLAB header (that is MAT5/MAT73). The first 4 bytes form
// the "type" word of a Fmatrix element. matio's version-4 detection checks
// that the type word decodes to a sane (M,O,P,T) tuple.
//
// type = M*1000 + O*100 + P*10 + T
//   M (0..4)  : byte order / machine     -> use 0 (little-endian IEEE)
//   O         : reserved, must be 0
//   P (0..5)  : data format of stored data
//   T (0..2)  : matrix type (0=full/numeric, 1=text, 2=sparse)

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Need enough bytes to carve the header fields plus a little payload.
    if (size < 24)
        return 0;

    // Carve the controlling fields from the fuzz input.
    // We fix M=0 (LE IEEE) and O=0 so Mat_Open takes the MAT4 branch reliably,
    // but let the fuzzer drive P (storage class) and T (matrix type).
    uint32_t P = data[0] % 6;   // 0..5
    uint32_t T = data[1] % 3;   // 0..2 (0 numeric, 1 text, 2 sparse)
    uint32_t type = 0u * 1000u + 0u * 100u + P * 10u + T;

    // mrows / ncols fully fuzzer-controlled (the assumption under test).
    uint32_t mrows =
        (uint32_t)data[4] | ((uint32_t)data[5] << 8) |
        ((uint32_t)data[6] << 16) | ((uint32_t)data[7] << 24);
    uint32_t ncols =
        (uint32_t)data[8] | ((uint32_t)data[9] << 8) |
        ((uint32_t)data[10] << 16) | ((uint32_t)data[11] << 24);

    uint32_t imagf = data[12] & 1u;

    // Variable name: short, fixed-content, always valid & NUL terminated on disk.
    // namelen counts bytes including the terminating NUL.
    const char var_name[] = "a";
    uint32_t namelen = (uint32_t)sizeof(var_name); // includes NUL

    // The payload is whatever fuzz bytes remain after our 16-byte control
    // window. This is intentionally NOT sized to match mrows*ncols*elemsize:
    // the mismatch between declared dims and the real stream is the point.
    const uint8_t *payload = data + 16;
    size_t payload_len = size - 16;

    // Assemble the MAT4 Fmatrix element.
    std::vector<uint8_t> buf;
    buf.reserve(20 + namelen + payload_len);

    auto put32 = [&buf](uint32_t v) {
        buf.push_back((uint8_t)(v & 0xff));
        buf.push_back((uint8_t)((v >> 8) & 0xff));
        buf.push_back((uint8_t)((v >> 16) & 0xff));
        buf.push_back((uint8_t)((v >> 24) & 0xff));
    };

    // Fmatrix header: type, mrows, ncols, imagf, namelen
    put32(type);
    put32(mrows);
    put32(ncols);
    put32(imagf);
    put32(namelen);

    // Variable name (namelen bytes, NUL terminated).
    buf.insert(buf.end(), var_name, var_name + namelen);

    // Data payload (deliberately mismatched length).
    buf.insert(buf.end(), payload, payload + payload_len);

    // Hand the crafted MAT4 buffer to the real public API via a temp file.
    FuzzerTemporaryFile temp_file(buf.data(), buf.size());

    mat_t *matfd = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
    if (matfd == nullptr)
        return 0;

    // Drive the MAT4 read path: info first, then full data read (ReadData ->
    // Mat_VarRead4). Only free what the library returned to us.
    matvar_t *matvar = Mat_VarReadNextInfo(matfd);
    if (matvar != nullptr) {
        Mat_VarReadDataAll(matfd, matvar);
        Mat_VarGetSize(matvar);
        Mat_VarFree(matvar);
    }

    Mat_Close(matfd);
    return 0;
}