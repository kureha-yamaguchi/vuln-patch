#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <limits.h>
#include "openjpeg.h"

#include <stdlib.h>
#include <stdio.h>

extern "C" int LLVMFuzzerInitialize(int* argc, char*** argv);
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *buf, size_t len);

typedef struct {
    const uint8_t* pabyData;
    size_t         nCurPos;
    size_t         nLength;
} MemFile;

static void ErrorCallback(const char *, void *) {}
static void WarningCallback(const char *, void *) {}
static void InfoCallback(const char *, void *) {}

static OPJ_SIZE_T ReadCallback(void* pBuffer, OPJ_SIZE_T nBytes,
                               void *pUserData)
{
    MemFile* memFile = (MemFile*)pUserData;
    if (memFile->nCurPos >= memFile->nLength) {
        return -1;
    }
    if (memFile->nCurPos + nBytes >= memFile->nLength) {
        size_t nToRead = memFile->nLength - memFile->nCurPos;
        memcpy(pBuffer, memFile->pabyData + memFile->nCurPos, nToRead);
        memFile->nCurPos = memFile->nLength;
        return nToRead;
    }
    if (nBytes == 0) {
        return -1;
    }
    memcpy(pBuffer, memFile->pabyData + memFile->nCurPos, nBytes);
    memFile->nCurPos += nBytes;
    return nBytes;
}

static OPJ_BOOL SeekCallback(OPJ_OFF_T nBytes, void * pUserData)
{
    MemFile* memFile = (MemFile*)pUserData;
    memFile->nCurPos = nBytes;
    return OPJ_TRUE;
}

static OPJ_OFF_T SkipCallback(OPJ_OFF_T nBytes, void * pUserData)
{
    MemFile* memFile = (MemFile*)pUserData;
    memFile->nCurPos += nBytes;
    return nBytes;
}

int LLVMFuzzerInitialize(int* /*argc*/, char*** /*argv*/)
{
    return 0;
}

static const unsigned char jpc_header[] = {0xff, 0x4f};
static const unsigned char jp2_box_jp[] = {0x6a, 0x50, 0x20, 0x20}; /* 'jP  ' */

struct Ctx {
    opj_codec_t* codec;
    opj_stream_t* stream;
    opj_image_t* image;
    MemFile mem;
};

static void CloseCtx(Ctx* c)
{
    if (c->image) opj_image_destroy(c->image);
    if (c->stream) opj_stream_destroy(c->stream);
    if (c->codec) opj_destroy_codec(c->codec);
    c->image = NULL;
    c->stream = NULL;
    c->codec = NULL;
}

static bool OpenCtx(Ctx* c, OPJ_CODEC_FORMAT fmt, const uint8_t* buf, size_t len)
{
    c->codec = NULL;
    c->stream = NULL;
    c->image = NULL;
    c->codec = opj_create_decompress(fmt);
    if (!c->codec) return false;
    opj_set_info_handler(c->codec, InfoCallback, NULL);
    opj_set_warning_handler(c->codec, WarningCallback, NULL);
    opj_set_error_handler(c->codec, ErrorCallback, NULL);

    opj_dparameters_t parameters;
    opj_set_default_decoder_parameters(&parameters);
    if (!opj_setup_decoder(c->codec, &parameters)) {
        CloseCtx(c);
        return false;
    }

    c->stream = opj_stream_create(1024, OPJ_TRUE);
    if (!c->stream) {
        CloseCtx(c);
        return false;
    }
    c->mem.pabyData = buf;
    c->mem.nLength = len;
    c->mem.nCurPos = 0;
    opj_stream_set_user_data_length(c->stream, len);
    opj_stream_set_read_function(c->stream, ReadCallback);
    opj_stream_set_seek_function(c->stream, SeekCallback);
    opj_stream_set_skip_function(c->stream, SkipCallback);
    opj_stream_set_user_data(c->stream, &c->mem, NULL);

    if (!opj_read_header(c->stream, c->codec, &c->image)) {
        CloseCtx(c);
        return false;
    }
    return true;
}

int LLVMFuzzerTestOneInput(const uint8_t *buf, size_t len)
{
    OPJ_CODEC_FORMAT eCodecFormat;
    if (len >= sizeof(jpc_header) &&
            memcmp(buf, jpc_header, sizeof(jpc_header)) == 0) {
        eCodecFormat = OPJ_CODEC_J2K;
    } else if (len >= 4 + sizeof(jp2_box_jp) &&
               memcmp(buf + 4, jp2_box_jp, sizeof(jp2_box_jp)) == 0) {
        eCodecFormat = OPJ_CODEC_JP2;
    } else {
        return 0;
    }

    Ctx c;
    if (!OpenCtx(&c, eCodecFormat, buf, len)) {
        return 0;
    }

    /* New route: query the codestream info / index after the main header,
       and use the tile grid to plan a second, tile-interior decode window. */
    OPJ_UINT32 tx0 = 0, ty0 = 0, tdx = 0, tdy = 0, tw = 0, th = 0;
    {
        opj_codestream_info_v2_t* info = opj_get_cstr_info(c.codec);
        if (info) {
            tx0 = info->tx0;
            ty0 = info->ty0;
            tdx = info->tdx;
            tdy = info->tdy;
            tw = info->tw;
            th = info->th;
            opj_destroy_cstr_info(&info);
        }
        opj_codestream_index_t* idx = opj_get_cstr_index(c.codec);
        if (idx) {
            opj_destroy_cstr_index(&idx);
        }
    }

    if ((OPJ_UINT64)tw * th > 100000) {
        CloseCtx(&c);
        return 0;
    }

    opj_image_t* psImage = c.image;
    OPJ_UINT32 width = psImage->x1 - psImage->x0;
    OPJ_UINT32 height = psImage->y1 - psImage->y0;
    OPJ_UINT32 width_to_read = width > 1024 ? 1024 : width;
    OPJ_UINT32 height_to_read = height > 1024 ? 1024 : height;

    /* Anchored decode (same window as the reference harness) */
    if (opj_set_decode_area(c.codec, psImage,
                            psImage->x0, psImage->y0,
                            psImage->x0 + width_to_read,
                            psImage->y0 + height_to_read)) {
        if (opj_decode(c.codec, c.stream, psImage)) {
            opj_end_decompress(c.codec, c.stream);
            opj_codestream_index_t* idx = opj_get_cstr_index(c.codec);
            if (idx) {
                opj_destroy_cstr_index(&idx);
            }
        }
    }
    OPJ_UINT32 ix0 = psImage->x0, iy0 = psImage->y0;
    OPJ_UINT32 ix1 = psImage->x1, iy1 = psImage->y1;
    CloseCtx(&c);

    /* Second pass: decode a window strictly inside one tile, with odd
       offsets, to stress the partial-tile DWT window computations. */
    if (tdx == 0 || tdy == 0 || tw == 0 || th == 0) return 0;
    uint8_t s0 = buf[len - 1];
    uint8_t s1 = len >= 2 ? buf[len - 2] : 0;
    OPJ_UINT32 tile = (OPJ_UINT32)(s0 | (s1 << 8)) % (tw * th);
    OPJ_UINT32 col = tile % tw, row = tile / tw;
    OPJ_UINT64 bx0 = (OPJ_UINT64)tx0 + (OPJ_UINT64)col * tdx;
    OPJ_UINT64 by0 = (OPJ_UINT64)ty0 + (OPJ_UINT64)row * tdy;
    OPJ_UINT64 bx1 = bx0 + tdx, by1 = by0 + tdy;
    if (bx0 < ix0) bx0 = ix0;
    if (by0 < iy0) by0 = iy0;
    if (bx1 > ix1) bx1 = ix1;
    if (by1 > iy1) by1 = iy1;
    if (bx1 <= bx0 || by1 <= by0) return 0;
    OPJ_UINT64 ww = bx1 - bx0, wh = by1 - by0;
    OPJ_UINT64 offx = (ww > 1) ? ((s0 | 1u) % ww) : 0;
    OPJ_UINT64 offy = (wh > 1) ? ((s1 | 1u) % wh) : 0;
    OPJ_UINT64 wx0 = bx0 + offx, wy0 = by0 + offy;
    OPJ_UINT64 wx1 = wx0 + 1 + ((s1 >> 1) % (bx1 - wx0));
    OPJ_UINT64 wy1 = wy0 + 1 + ((s0 >> 1) % (by1 - wy0));
    if (wx1 > bx1) wx1 = bx1;
    if (wy1 > by1) wy1 = by1;
    if (wx1 - wx0 > 1024) wx1 = wx0 + 1024;
    if (wy1 - wy0 > 1024) wy1 = wy0 + 1024;
    if (wx1 <= wx0 || wy1 <= wy0) return 0;

    Ctx c2;
    if (!OpenCtx(&c2, eCodecFormat, buf, len)) {
        return 0;
    }
    if (opj_set_decode_area(c2.codec, c2.image,
                            (OPJ_INT32)wx0, (OPJ_INT32)wy0,
                            (OPJ_INT32)wx1, (OPJ_INT32)wy1)) {
        if (opj_decode(c2.codec, c2.stream, c2.image)) {
            opj_end_decompress(c2.codec, c2.stream);
        }
    }
    CloseCtx(&c2);
    return 0;
}