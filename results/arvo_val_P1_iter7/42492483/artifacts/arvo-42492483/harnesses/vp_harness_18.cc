#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <string>
#include <vector>
#include "fuzzer_temp_file.h"
#include "matio.h"

// H4: drive the MAT4 (level-4) reader path (Mat_VarRead4) via the public
// Mat_Open / Mat_VarReadNext API.  The root cause we probe is the reader's
// trust that the declared dims (mrows*ncols) agree with the actual size of
// the backing data stream: SafeMulDims -> nelems -> malloc(nbytes) ->
// ReadDoubleData(nelems).  A MAT4 Fmatrix header whose mrows/ncols are large
// while the payload is short exercises that mismatch in a format untouched by
// the HDF5 compact-layout fix.
//
// We ALSO keep the reference harness's exact byte-to-API mapping for the
// recorded PoC: when the fuzz bytes already look like a MATLAB 7.3 / generic
// container we feed (data,size) straight to Mat_Open via a temp file, so the
// seeded PoC still reaches Mat_VarRead73 the same way the reference harness
// drove it.

// A MAT4 "level 4" file has no magic string; the first field of the first
// Fmatrix header is a 32-bit "type" word.  We only synthesise a MAT4 container
// when the input does NOT begin with the MATLAB text banner, so the PoC path
// is preserved untouched.

static uint32_t rd_u32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static void put_u32(std::vector<uint8_t> &v, uint32_t x) {
    v.push_back((uint8_t)(x & 0xff));
    v.push_back((uint8_t)((x >> 8) & 0xff));
    v.push_back((uint8_t)((x >> 16) & 0xff));
    v.push_back((uint8_t)((x >> 24) & 0xff));
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1)
        return 0;

    // If the input looks like a MATLAB banner (5.0 / 7.3 container), keep the
    // reference harness's mapping exactly so the recorded PoC still drives the
    // Mat_VarRead73 / H5Dread path.
    bool looks_matlab =
        (size >= 6 && data[0] == 'M' && data[1] == 'A' && data[2] == 'T' &&
         data[3] == 'L' && data[4] == 'A' && data[5] == 'B');

    if (looks_matlab) {
        FuzzerTemporaryFile temp_file(data, size);
        mat_t *matfd = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
        if (matfd == nullptr)
            return 0;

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
        return 0;
    }

    // Otherwise synthesise a MAT4 (level-4) container and let the fuzzer carve
    // the controlling header fields.  MAT4 Fmatrix header layout (little
    // endian, "type" assembled as MOPT = 1000*M + 100*O + 10*P + T):
    //   u32 type    -> we build it from carved M/O/P/T so the reader accepts it
    //   u32 mrows   -> carved (controls nelems, NOT clamped)
    //   u32 ncols   -> carved (controls nelems, NOT clamped)
    //   u32 imagf   -> carved (0 or 1)
    //   u32 namelen -> name length including trailing NUL
    //   name bytes
    //   data payload (deliberately short vs mrows*ncols)
    if (size < 8)
        return 0;

    // Carve controlling fields from the front of the fuzz input.
    uint32_t mrows = rd_u32(data + 0);
    uint32_t ncols = (size >= 8) ? rd_u32(data + 4) : 1;
    uint8_t imagf = (size >= 9) ? (data[8] & 1) : 0;
    uint8_t type_sel = (size >= 10) ? data[9] : 0;

    // Keep the allocation request bounded so we don't OOM the process before
    // the read, but still allow the overflow-of-stream situation: large
    // element count relative to a tiny payload.  Mask to a few million
    // elements so malloc succeeds and ReadDoubleData walks off the file.
    mrows = mrows % 300000u;
    ncols = ncols % 8u;
    if (mrows == 0) mrows = 1;
    if (ncols == 0) ncols = 1;

    // Build the MOPT type word.  O (byte order) 0, data format P:
    //   P==0 -> double, P==1 -> float, P==2 -> int32, ... class T:
    //   T==0 numeric, T==1 text, T==2 sparse.
    // We pick between a couple of valid combinations from the fuzz byte so the
    // reader accepts the header and dispatches to Mat_VarRead4.
    uint32_t P;
    switch (type_sel % 5) {
        case 0: P = 0; break; // double
        case 1: P = 1; break; // single/float
        case 2: P = 2; break; // int32
        case 3: P = 3; break; // int16
        default: P = 4; break; // uint16 / etc
    }
    uint32_t T = (type_sel & 0x40) ? 1u : 0u; // numeric or text
    uint32_t mopt = 0u /*M=0 little-endian*/ + 0u /*O*/ + P * 10u + T;

    // Payload: a deliberately short run of bytes taken from the remaining fuzz
    // input, far smaller than mrows*ncols*8 so the read indexes past it.
    const uint8_t *payload = data + 8;
    size_t payload_len = (size > 8) ? (size - 8) : 0;
    if (payload_len > 4096)
        payload_len = 4096; // keep per-input work small

    std::vector<uint8_t> buf;
    buf.reserve(64 + payload_len);

    const char name[] = "a";
    uint32_t namelen = (uint32_t)sizeof(name); // includes NUL

    put_u32(buf, mopt);
    put_u32(buf, mrows);
    put_u32(buf, ncols);
    put_u32(buf, imagf);
    put_u32(buf, namelen);
    buf.insert(buf.end(), name, name + namelen);
    buf.insert(buf.end(), payload, payload + payload_len);

    FuzzerTemporaryFile temp_file(buf.data(), buf.size());
    mat_t *matfd = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
    if (matfd == nullptr)
        return 0;

    // Drive the MAT4 read path.  Mat_VarReadNext (info + data) dispatches into
    // ReadData -> Mat_VarRead4 for this container, which is the assigned
    // sibling site.
    matvar_t *matvar = nullptr;
    while ((matvar = Mat_VarReadNext(matfd)) != nullptr) {
        Mat_VarGetSize(matvar);
        Mat_VarFree(matvar);
    }

    Mat_Close(matfd);
    return 0;
}