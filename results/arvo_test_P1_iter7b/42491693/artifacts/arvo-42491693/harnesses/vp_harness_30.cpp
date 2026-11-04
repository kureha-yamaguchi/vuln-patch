#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include "fuzzer_temp_file.h"
#include "matio_wrap.h"

#include <cstdio>
#include <cstring>

#include "matio.h"

// H7: drive a MAT4 (level-4 binary) container through the same
// read-data region as the recorded crash. We build a MAT4 "Fmatrix"
// header in the harness so that Mat_Open identifies the file as
// MAT_FT_MAT4, then let MatioRead walk variables through
// Mat_VarReadNextInfo -> Mat_VarReadDataAll -> ReadData -> Mat_VarRead4
// (whose data path is Mat_VarReadDataLinear4 / ReadDataSlab1), the MAT4
// sibling of the faulting MAT73 read path. The fuzzer owns the MAT4
// type word, mrows, ncols, namelen and payload, so dims/stride/edge and
// the trusted datapos state are all under its control.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // ---- Route 1 (anchor): keep the reference harness mapping exactly.
    // The recorded PoC is shaped for this call; feed (data,size) verbatim.
    {
        FuzzerTemporaryFile temp_file(data, size);
        MatioRead(temp_file.filename());
    }

    // ---- Route 2 (new): synthesize a MAT4 container from fuzz bytes and
    // drive it through the MAT4 read path (Mat_VarRead4 sibling region).
    //
    // MAT4 variable header layout (5 x int32, little-endian on GLNXA64):
    //   type   : MOPT = 1000*M + 100*O + 10*P + T
    //   mrows  : number of rows
    //   ncols  : number of columns
    //   imagf  : 0 real / 1 complex
    //   namelen: length of the variable name INCLUDING the NUL terminator
    // followed by the name bytes, then the data payload.
    //
    // We carve type/mrows/ncols/imagf/namelen directly from the fuzz input
    // and hand libFuzzer the full range (no clamping), so dimension and
    // stride-related state going into Mat_VarReadDataLinear4 / ReadDataSlab1
    // can be driven into inconsistent regimes.

    if (size >= 20) {
        const size_t MAX_NAME = 64;

        uint32_t type;
        int32_t  mrows, ncols, imagf, namelen;
        {
            size_t off = 0;
            memcpy(&type,    data + off, 4); off += 4;
            memcpy(&mrows,   data + off, 4); off += 4;
            memcpy(&ncols,   data + off, 4); off += 4;
            memcpy(&imagf,   data + off, 4); off += 4;
            memcpy(&namelen, data + off, 4); off += 4;

            const uint8_t *payload     = data + off;
            size_t         payload_len = size - off;

            // Bound the name length used for header construction so we can
            // build a well-formed header; the value written into the file's
            // namelen field is still fuzzer-controlled below.
            size_t name_in_file = (size_t)(uint32_t)namelen;
            if (name_in_file > MAX_NAME) name_in_file = MAX_NAME;

            // Total file = 20-byte header + name_in_file bytes + payload.
            size_t name_payload = name_in_file;
            if (name_payload > payload_len) name_payload = payload_len;

            size_t rest = payload_len - name_payload;

            size_t buf_len = 20 + name_in_file + rest;
            uint8_t *buf = (uint8_t *)malloc(buf_len);
            if (buf) {
                size_t o = 0;
                memcpy(buf + o, &type,    4); o += 4;
                memcpy(buf + o, &mrows,   4); o += 4;
                memcpy(buf + o, &ncols,   4); o += 4;
                memcpy(buf + o, &imagf,   4); o += 4;
                // Write the fuzzer's own namelen value into the file so the
                // parser trusts a possibly-inconsistent name length.
                memcpy(buf + o, &namelen, 4); o += 4;

                // Name field: fill from payload, then NUL-terminate last byte
                // so Mat_VarReadNextInfo4 sees a terminated name.
                if (name_in_file > 0) {
                    memcpy(buf + o, payload, name_payload);
                    if (name_payload < name_in_file)
                        memset(buf + o + name_payload, 'a',
                               name_in_file - name_payload);
                    buf[o + name_in_file - 1] = '\0';
                    o += name_in_file;
                }

                // Remaining payload bytes become the variable data region.
                if (rest > 0) {
                    memcpy(buf + o, payload + name_payload, rest);
                    o += rest;
                }

                FuzzerTemporaryFile mat4_file(buf, buf_len);
                free(buf);

                // Walk the MAT4 file through the full read region. Mat_Open
                // will fall back to MAT_FT_MAT4 when the content isn't a
                // recognized MAT5/MAT73 signature, exercising Mat_VarRead4
                // and the linear-read sibling path.
                mat_t *m = Mat_Open(mat4_file.filename(), MAT_ACC_RDONLY);
                if (m) {
                    matvar_t *v;
                    while ((v = Mat_VarReadNextInfo(m)) != nullptr) {
                        // Read all data -> ReadData -> Mat_VarRead4.
                        Mat_VarReadDataAll(m, v);

                        // Also drive the explicit linear-read entry point,
                        // whose MAT4 implementation is Mat_VarReadDataLinear4,
                        // with fuzzer-influenced start/stride/edge derived
                        // from the declared dimensions.
                        int start  = 0;
                        int stride = 1;
                        int edge   = 1;
                        if (v->rank > 0 && v->dims != nullptr) {
                            // edge from first dimension, unclamped intent but
                            // kept to a sane integer to avoid trivial alloc OOM.
                            size_t d0 = v->dims[0];
                            edge = (int)(d0 & 0x7fffffff);
                            if (edge < 1) edge = 1;
                        }
                        // Give the fuzzer a knob over stride/start via type byte.
                        stride = 1 + (int)((type >> 4) & 0x3);
                        start  = (int)(type & 0x3);

                        size_t need = (size_t)edge *
                                      (v->data_size ? v->data_size : 1);
                        if (need > 0 && need < (1u << 20)) {
                            void *out = malloc(need);
                            if (out) {
                                memset(out, 0, need);
                                Mat_VarReadDataLinear(m, v, out, start,
                                                      stride, edge);
                                free(out);
                            }
                        }

                        Mat_VarGetSize(v);
                        Mat_VarFree(v);
                    }
                    Mat_Close(m);
                }
            }
        }
    }

    return 0;
}