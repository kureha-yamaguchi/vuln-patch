#include <cstddef>
#include <cstdint>
#include <cstdlib>

#include "fuzzer_temp_file.h"
#include "matio_wrap.h"

#include <cstdio>
#include <cstring>

// H7: Mat_VarReadDataLinear4 — MAT4 (level 4 binary) sibling read path.
//
// Primary route (anchor): feed the PoC bytes verbatim to MatioRead via a temp
// file, exactly like the reference harness. This preserves the recorded PoC's
// byte-to-API mapping so the seeded crash still reproduces on the vulnerable
// build.
//
// Exploration route: when the fuzzer mutates the input so that the first byte
// is NOT the MAT73/HDF5 signature byte, we instead synthesize a MAT4 "Fmatrix"
// container in memory and drive it through Mat_Open -> Mat_VarReadNextInfo ->
// Mat_VarReadDataLinear, reaching the MAT4 sibling read path (Mat_VarRead4 /
// Mat_VarReadDataLinear4) that no accepted harness exercises. The MAT4 header
// fields (mrows/ncols/type/namelen/imagf) are carved straight from the fuzz
// bytes and left unclamped so the fuzzer can violate dim/stride assumptions.

static void run_mat4_variant(const uint8_t *data, size_t size) {
    // Need at least the controlling header bytes.
    if ( size < 24 )
        return;

    // Carve the MAT4 header-controlling fields from fuzz bytes (unclamped).
    uint32_t type    = ((uint32_t)data[0]) | ((uint32_t)data[1] << 8) |
                       ((uint32_t)data[2] << 16) | ((uint32_t)data[3] << 24);
    uint32_t mrows   = ((uint32_t)data[4]) | ((uint32_t)data[5] << 8) |
                       ((uint32_t)data[6] << 16) | ((uint32_t)data[7] << 24);
    uint32_t ncols   = ((uint32_t)data[8]) | ((uint32_t)data[9] << 8) |
                       ((uint32_t)data[10] << 16) | ((uint32_t)data[11] << 24);
    uint32_t imagf   = ((uint32_t)data[12]) | ((uint32_t)data[13] << 8) |
                       ((uint32_t)data[14] << 16) | ((uint32_t)data[15] << 24);
    uint32_t namelen = ((uint32_t)data[16]) | ((uint32_t)data[17] << 8) |
                       ((uint32_t)data[18] << 16) | ((uint32_t)data[19] << 24);

    // Keep the container buildable: bound namelen so the header+name fits, but
    // DO NOT clamp mrows/ncols/type/imagf — those are what the sibling trusts.
    if ( namelen == 0 || namelen > 64 )
        namelen = 8;

    const uint8_t *payload = data + 20;
    size_t payload_len = size - 20;

    // MAT4 Fmatrix header is 5 int32 fields (type,mrows,ncols,imagf,namelen),
    // followed by the variable name (namelen bytes, NUL-terminated), followed
    // by the data payload.
    size_t hdr = 5 * 4;
    size_t total = hdr + namelen + payload_len;
    uint8_t *buf = (uint8_t*)malloc(total);
    if ( !buf )
        return;

    size_t off = 0;
    memcpy(buf + off, &type,    4); off += 4;
    memcpy(buf + off, &mrows,   4); off += 4;
    memcpy(buf + off, &ncols,   4); off += 4;
    memcpy(buf + off, &imagf,   4); off += 4;
    memcpy(buf + off, &namelen, 4); off += 4;

    // Variable name: printable, NUL-terminated.
    for ( uint32_t i = 0; i < namelen; i++ )
        buf[off + i] = (i + 1 == namelen) ? 0 : 'a';
    off += namelen;

    if ( payload_len > 0 ) {
        memcpy(buf + off, payload, payload_len);
        off += payload_len;
    }

    FuzzerTemporaryFile temp_file(buf, total);
    free(buf);

    mat_t *mat = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
    if ( mat == nullptr )
        return;

    matvar_t *matvar = Mat_VarReadNextInfo(mat);
    if ( matvar != nullptr ) {
        // Drive the MAT4 linear read sibling path. start/stride/edge are carved
        // from the tail of the input so the fuzzer controls the slab geometry
        // that Mat_VarReadDataLinear4 validates against dims.
        int start  = 0;
        int stride = 1;
        int edge   = (int)(mrows ? (mrows % 16) + 1 : 1);
        if ( size >= 24 ) {
            start  = (int)(data[20 % size] & 0x07);
            stride = (int)((data[21 % size] & 0x07) + 1);
            edge   = (int)((data[22 % size] & 0x0f) + 1);
        }

        // Allocate a small destination buffer; the library will refuse reads
        // that exceed its computed nelems, but we want to exercise the path.
        size_t want = (size_t)edge * 8;
        if ( want == 0 )
            want = 8;
        if ( want > (size_t)(1 << 16) )
            want = (size_t)(1 << 16);
        void *out = malloc(want);
        if ( out != nullptr ) {
            memset(out, 0, want);
            Mat_VarReadDataLinear(mat, matvar, out, start, stride, edge);
            free(out);
        }

        Mat_VarGetSize(matvar);
        Mat_VarFree(matvar);
    }

    Mat_Close(mat);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if ( size == 0 )
        return 0;

    // Anchor route: if the input looks like the recorded PoC (its first byte is
    // 0xad — the MAT73/HDF5-ish signature the reference harness relies on), feed
    // the bytes verbatim to MatioRead exactly as the reference harness does.
    // This keeps the PoC's byte-to-API mapping so the seeded crash reproduces.
    if ( data[0] == 0xad ) {
        FuzzerTemporaryFile temp_file(data, size);
        return MatioRead(temp_file.filename());
    }

    // Exploration route: synthesize a MAT4 container and drive the MAT4 linear
    // read sibling path. This avoids the bundled-HDF5 strlen overflow in the
    // MAT73 next-info/link-iteration stage entirely.
    run_mat4_variant(data, size);
    return 0;
}