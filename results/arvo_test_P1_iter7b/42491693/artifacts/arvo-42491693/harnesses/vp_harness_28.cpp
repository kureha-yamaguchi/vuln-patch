#include <cstddef>
#include <cstdint>
#include <cstdlib>

#include "fuzzer_temp_file.h"
#include "matio_wrap.h"

// Public matio API we drive directly. These are declared in matio.h, which is
// pulled in transitively by matio_wrap.h.
extern "C" {
mat_t   *Mat_Open(const char *matname, int mode);
int      Mat_Close(mat_t *mat);
matvar_t*Mat_VarReadNextInfo(mat_t *mat);
int      Mat_VarReadDataLinear(mat_t *mat, matvar_t *matvar, void *data,
                               int start, int stride, int edge);
void     Mat_VarFree(matvar_t *matvar);
size_t   Mat_VarGetSize(matvar_t *matvar);
int      Mat_Rewind(mat_t *mat);
}

// A minimal, well-formed-ish MAT4 "Fmatrix" header + payload so that
// Mat_Open identifies the file as MAT_FT_MAT4 and Mat_VarReadNextInfo4 parses
// one matrix variable. The actual mrows/ncols/type/namelen/data come from the
// fuzz input so the linear-read path sees attacker-controlled dims and
// start/stride/edge.
//
// MAT4 matrix header layout (5 int32 fields on a little-endian LP machine):
//   type   : MOPT (encodes endianness/format/precision/matrix-type)
//   mrows  : number of rows
//   ncols  : number of columns
//   imagf  : 0=real, 1=complex
//   namelen: length of variable name including trailing NUL
// followed by the name bytes, then the data payload.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // We need enough bytes to carve the control fields plus build a header.
    if (size < 32)
        return 0;

    // Carve the fields that steer Mat_VarReadDataLinear4.
    // Give libFuzzer the FULL int range for start/stride/edge: these feed the
    //   (size_t)stride*(edge-1)+start+1 > nelems
    // guard and the subsequent fseek/ReadDataSlab1, and are exactly the values
    // the faulting function trusts.
    int start, stride, edge;
    uint32_t u_type, u_mrows, u_ncols, u_imagf, u_namelen;
    std::memcpy(&start,     data +  0, 4);
    std::memcpy(&stride,    data +  4, 4);
    std::memcpy(&edge,      data +  8, 4);
    std::memcpy(&u_type,    data + 12, 4);
    std::memcpy(&u_mrows,   data + 16, 4);
    std::memcpy(&u_ncols,   data + 20, 4);
    std::memcpy(&u_imagf,   data + 24, 4);
    std::memcpy(&u_namelen, data + 28, 4);

    const uint8_t *payload = data + 32;
    size_t payload_len = size - 32;

    // Build the MAT4 file in memory, then hand it to Mat_Open via a temp file
    // (Mat_Open needs a path). Keep per-input work small.
    //
    // Construct the 20-byte matrix header. We let the fuzzer own the semantic
    // fields but bound namelen so the name region stays inside the buffer and
    // the file still identifies as MAT4. type is masked to a plausible MOPT so
    // Mat_VarReadNextInfo4 does not reject it immediately on every input.
    uint32_t type    = u_type % 10000u;      // keeps MOPT small/valid-ish
    uint32_t mrows   = u_mrows;
    uint32_t ncols   = u_ncols;
    uint32_t imagf   = u_imagf & 1u;
    uint32_t namelen = (u_namelen % 16u) + 1u; // 1..16, includes trailing NUL

    size_t hdr_sz  = 5u * 4u;                 // 5 int32 header fields
    size_t name_sz = namelen;                 // name bytes (NUL-terminated)
    size_t total   = hdr_sz + name_sz + payload_len;

    uint8_t *buf = (uint8_t *)std::malloc(total);
    if (!buf)
        return 0;

    size_t off = 0;
    std::memcpy(buf + off, &type,    4); off += 4;
    std::memcpy(buf + off, &mrows,   4); off += 4;
    std::memcpy(buf + off, &ncols,   4); off += 4;
    std::memcpy(buf + off, &imagf,   4); off += 4;
    std::memcpy(buf + off, &namelen, 4); off += 4;

    // Variable name: derive from payload bytes, force last byte NUL.
    for (size_t i = 0; i < name_sz; i++) {
        uint8_t c = (payload_len > i) ? payload[i] : (uint8_t)('a' + (i & 7));
        buf[off + i] = c;
    }
    if (name_sz > 0)
        buf[off + name_sz - 1] = '\0';
    off += name_sz;

    // Remaining bytes are the numeric data payload for the matrix.
    if (payload_len > 0)
        std::memcpy(buf + off, payload, payload_len);

    FuzzerTemporaryFile temp_file(buf, total);
    std::free(buf);

    mat_t *mat = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
    if (mat == nullptr)
        return 0;

    // NEW ROUTE: iterate variables via the MAT4 info path, then drive each
    // through the public linear-read entry point, which dispatches into
    // Mat_VarReadDataLinear4 for MAT4 files. This is the sibling site H7:
    // it trusts matvar->rank/dims and internal->datapos derived from the file,
    // and validates nelems only against the attacker-chosen start/stride/edge.
    matvar_t *matvar = nullptr;
    int guard = 0;
    while ((matvar = Mat_VarReadNextInfo(mat)) != nullptr && guard < 64) {
        guard++;

        // Give the linear reader a destination buffer. Size it generously but
        // bounded; if the library reads past its own declared dims that is the
        // bug we want to surface.
        size_t want = 4096;
        void *out = std::malloc(want);
        if (out) {
            std::memset(out, 0, want);
            // Drive with fuzzer-controlled start/stride/edge: do NOT clamp.
            Mat_VarReadDataLinear(mat, matvar, out, start, stride, edge);
            std::free(out);
        }

        // Also touch the size path, which recomputes dims from the same state.
        Mat_VarGetSize(matvar);

        Mat_VarFree(matvar);
    }

    // Re-run once over a rewound file through a second, different carving of
    // the control fields, so the same parsed state is exercised with another
    // (start,stride,edge) triple without re-discovering it from scratch.
    if (Mat_Rewind(mat) == 0) {
        int start2  = stride;
        int stride2 = edge;
        int edge2   = start;
        matvar = Mat_VarReadNextInfo(mat);
        if (matvar != nullptr) {
            size_t want = 2048;
            void *out = std::malloc(want);
            if (out) {
                std::memset(out, 0, want);
                Mat_VarReadDataLinear(mat, matvar, out, start2, stride2, edge2);
                std::free(out);
            }
            Mat_VarFree(matvar);
        }
    }

    Mat_Close(mat);
    return 0;
}