#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <string>
#include <vector>
#include "fuzzer_temp_file.h"
#include "matio.h"

#include <cstdio>
#include <cstring>

// Build a MAT v5 (classic binary) container so the library dispatches into
// Mat_VarRead5 (sibling of the crashing Mat_VarRead73). The fuzzer owns the
// dimension fields and the data-tag byte count so it can create a mismatch
// between dims*data_size (allocation) and the stored tag length (read count),
// which is the H4 sibling of the original heap-buffer-overflow.

static void put_u32(std::vector<uint8_t> &b, uint32_t v) {
    b.push_back((uint8_t)(v & 0xff));
    b.push_back((uint8_t)((v >> 8) & 0xff));
    b.push_back((uint8_t)((v >> 16) & 0xff));
    b.push_back((uint8_t)((v >> 24) & 0xff));
}

static void put_i32(std::vector<uint8_t> &b, int32_t v) {
    put_u32(b, (uint32_t)v);
}

// MAT v5 element tags are 8 bytes: type (u32), nbytes (u32).
static void put_tag(std::vector<uint8_t> &b, uint32_t type, uint32_t nbytes) {
    put_u32(b, type);
    put_u32(b, nbytes);
}

// matio MAT_T_* numeric codes (stable on-disk values, not guessed APIs)
enum {
    T_INT8    = 1,
    T_UINT8   = 2,
    T_INT16   = 3,
    T_UINT16  = 4,
    T_INT32   = 5,
    T_UINT32  = 6,
    T_SINGLE  = 7,
    T_DOUBLE  = 9,
    T_INT64   = 12,
    T_UINT64  = 13,
    T_MATRIX  = 14,
    T_UTF8    = 16
};

// matio MAT_C_* class codes
enum {
    C_CELL   = 1,
    C_STRUCT = 2,
    C_CHAR   = 4,
    C_DOUBLE = 6,
    C_SINGLE = 7,
    C_INT8   = 8,
    C_UINT8  = 9,
    C_INT16  = 10,
    C_UINT16 = 11,
    C_INT32  = 12,
    C_UINT32 = 13,
    C_INT64  = 14,
    C_UINT64 = 15
};

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Need a few control bytes.
    if ( size < 16 )
        return 0;

    // Carve controlling fields from the fuzz input. Give the fuzzer the full
    // range of each field (no clamping toward "safe" values).
    size_t p = 0;
    uint8_t class_sel   = data[p++];        // pick a numeric class
    uint8_t type_sel    = data[p++];        // pick the data element type
    uint8_t rank_sel    = data[p++];        // rank (number of dimensions)
    uint8_t flags       = data[p++];        // complex/global/logical flags

    // Two dimension values driven by the fuzzer.
    int32_t dim0 = (int32_t)(data[p] | (data[p+1] << 8)); p += 2;
    int32_t dim1 = (int32_t)(data[p] | (data[p+1] << 8)); p += 2;

    // The data-tag byte count — the field whose mismatch against dims*size
    // drives the over-read. Full 32-bit range from the fuzzer.
    uint32_t data_nbytes = (uint32_t)(data[p] | (data[p+1] << 8) |
                                      (data[p+2] << 16) | (data[p+3] << 24));
    p += 4;

    // Map class selector into the numeric MAT_C_* classes that Mat_VarRead5
    // allocates and reads for.
    static const uint32_t classes[] = {
        C_DOUBLE, C_SINGLE, C_INT8, C_UINT8, C_INT16, C_UINT16,
        C_INT32, C_UINT32, C_INT64, C_UINT64, C_CHAR
    };
    static const uint32_t types_for[] = {
        T_DOUBLE, T_SINGLE, T_INT8, T_UINT8, T_INT16, T_UINT16,
        T_INT32, T_UINT32, T_INT64, T_UINT64, T_UTF8
    };
    uint32_t cls  = classes[class_sel % (sizeof(classes)/sizeof(classes[0]))];

    // The data element type — let the fuzzer either match the class or pick a
    // mismatched type code, which changes data_size and the read count.
    static const uint32_t types[] = {
        T_INT8, T_UINT8, T_INT16, T_UINT16, T_INT32, T_UINT32,
        T_SINGLE, T_DOUBLE, T_INT64, T_UINT64, T_UTF8
    };
    uint32_t dtype = types[type_sel % (sizeof(types)/sizeof(types[0]))];

    // Rank: at least 2 as MAT v5 requires, bounded so the dims array is small.
    int32_t rank = 2 + (rank_sel % 4);     // 2..5

    // ---- Build the MAT v5 container ----
    std::vector<uint8_t> f;
    f.reserve(256 + size);

    // 116-byte text header (content irrelevant, but must look like MAT 5).
    const char *hdrtext =
        "MATLAB 5.0 MAT-file, Platform: GLNXA64, Created by fuzz harness";
    size_t hlen = std::strlen(hdrtext);
    for ( size_t i = 0; i < 116; i++ )
        f.push_back(i < hlen ? (uint8_t)hdrtext[i] : (uint8_t)' ');

    // 8 bytes subsys data offset (unused -> zero/space).
    for ( int i = 0; i < 8; i++ ) f.push_back(0x00);

    // Version (2 bytes) = 0x0100, Endian indicator "IM" (little-endian host
    // reads "IM" as no-swap). matio checks these bytes.
    f.push_back(0x00); f.push_back(0x01);   // version 0x0100
    f.push_back('I');  f.push_back('M');    // endian marker

    // Now at offset 128 begins the data: a miMATRIX element.
    // We build the matrix body first so we know its length.
    std::vector<uint8_t> body;

    // Array flags subelement: tag + 8 bytes (flags/class + reserved).
    put_tag(body, T_UINT32, 8);
    // byte 0 = class, byte 1 = flags
    uint32_t flagword = (cls & 0xff) | (((uint32_t)flags & 0x0e) << 8);
    put_u32(body, flagword);
    put_u32(body, 0); // undefined / array nzmax

    // Dimensions array subelement: rank int32 values.
    uint32_t dims_bytes = (uint32_t)(rank * 4);
    put_tag(body, T_INT32, dims_bytes);
    for ( int i = 0; i < rank; i++ ) {
        if ( i == 0 ) put_i32(body, dim0);
        else if ( i == 1 ) put_i32(body, dim1);
        else put_i32(body, 1);
    }
    // pad dims to 8-byte boundary
    while ( body.size() % 8 != 0 ) body.push_back(0x00);

    // Array name subelement: a short name.
    const char name[] = "v";
    put_tag(body, T_INT8, (uint32_t)std::strlen(name));
    for ( size_t i = 0; i < std::strlen(name); i++ )
        body.push_back((uint8_t)name[i]);
    while ( body.size() % 8 != 0 ) body.push_back(0x00);

    // Real part data subelement: this is the tag whose nbytes the fuzzer owns.
    // We declare data_nbytes but only append a bounded amount of actual
    // payload taken from the remaining fuzz bytes — so the declared length can
    // far exceed what is stored, and dims*data_size can disagree with it.
    size_t remain = (p < size) ? (size - p) : 0;

    // Cap how many payload bytes we actually write so the file stays small and
    // the harness runs fast; the DECLARED tag length is still the fuzzer's.
    uint32_t declared = data_nbytes;
    size_t to_write = remain;
    if ( to_write > 4096 ) to_write = 4096;

    put_tag(body, dtype, declared);
    for ( size_t i = 0; i < to_write; i++ )
        body.push_back(data[p + i]);
    // pad to 8-byte boundary
    while ( body.size() % 8 != 0 ) body.push_back(0x00);

    // If complex flag set, append an imaginary part tag too.
    if ( flags & 0x08 ) {
        uint32_t decl2 = declared;
        put_tag(body, dtype, decl2);
        size_t w2 = to_write;
        for ( size_t i = 0; i < w2; i++ )
            body.push_back(data[p + i]);
        while ( body.size() % 8 != 0 ) body.push_back(0x00);
    }

    // Emit the outer miMATRIX tag then the body.
    put_tag(f, T_MATRIX, (uint32_t)body.size());
    f.insert(f.end(), body.begin(), body.end());

    // ---- Feed the container through the public API ----
    FuzzerTemporaryFile temp_file(f.data(), f.size());

    mat_t *matfd = nullptr;
    try {
        matfd = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
    } catch (...) {
        return 0;
    }
    if ( matfd == nullptr )
        return 0;

    // Drive through Mat_VarReadNext — a public entry point that reads both
    // info and data in one call, dispatching into ReadData -> Mat_VarRead5
    // for this classic v5 file. This is a route the accepted harnesses do not
    // take (they use Mat_VarReadNextInfo + Mat_VarReadDataAll).
    try {
        matvar_t *matvar = nullptr;
        int guard = 0;
        while ( (matvar = Mat_VarReadNext(matfd)) != nullptr && guard < 32 ) {
            // Touch the fully-read variable so the data path is exercised.
            Mat_VarGetSize(matvar);
            Mat_VarFree(matvar);
            guard++;
        }
    } catch (...) {
        try { Mat_Close(matfd); } catch (...) {}
        return 0;
    }

    try {
        Mat_Close(matfd);
    } catch (...) {
    }

    return 0;
}