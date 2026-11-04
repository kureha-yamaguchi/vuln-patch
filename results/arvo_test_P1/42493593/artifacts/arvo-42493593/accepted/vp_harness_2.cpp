#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <limits.h>
#include "openjpeg.h"

#include <stdlib.h>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *buf, size_t len);

typedef struct {
    const uint8_t* pabyData;
    size_t         nCurPos;
    size_t         nLength;
} MemFile;

static void ErrorCallback(const char *, void *) {}
static void WarningCallback(const char *, void *) {}
static void InfoCallback(const char *, void *) {}

static OPJ_SIZE_T ReadCallback(void* pBuffer, OPJ_SIZE_T nBytes, void *pUserData)
{
    MemFile* memFile = (MemFile*)pUserData;
    if (memFile->nCurPos >= memFile->nLength) {
        return (OPJ_SIZE_T)-1;
    }
    if (memFile->nCurPos + nBytes >= memFile->nLength) {
        size_t nToRead = memFile->nLength - memFile->nCurPos;
        memcpy(pBuffer, memFile->pabyData + memFile->nCurPos, nToRead);
        memFile->nCurPos = memFile->nLength;
        return nToRead;
    }
    if (nBytes == 0) {
        return (OPJ_SIZE_T)-1;
    }
    memcpy(pBuffer, memFile->pabyData + memFile->nCurPos, nBytes);
    memFile->nCurPos += nBytes;
    return nBytes;
}

static OPJ_BOOL SeekCallback(OPJ_OFF_T nBytes, void * pUserData)
{
    MemFile* memFile = (MemFile*)pUserData;
    memFile->nCurPos = (size_t)nBytes;
    return OPJ_TRUE;
}

static OPJ_OFF_T SkipCallback(OPJ_OFF_T nBytes, void * pUserData)
{
    MemFile* memFile = (MemFile*)pUserData;
    memFile->nCurPos += (size_t)nBytes;
    return nBytes;
}

static const unsigned char jpc_header[] = {0xff, 0x4f};
static const unsigned char jp2_box_jp[] = {0x6a, 0x50, 0x20, 0x20};

static bool Open(OPJ_CODEC_FORMAT fmt, const uint8_t *buf, size_t len,
                 MemFile *mf, opj_codec_t **pCodec, opj_stream_t **pStream,
                 opj_image_t **pImage)
{
    *pCodec = NULL; *pStream = NULL; *pImage = NULL;
    opj_codec_t* pCodec_ = opj_create_decompress(fmt);
    if (!pCodec_) return false;
    opj_set_info_handler(pCodec_, InfoCallback, NULL);
    opj_set_warning_handler(pCodec_, WarningCallback, NULL);
    opj_set_error_handler(pCodec_, ErrorCallback, NULL);

    opj_dparameters_t parameters;
    opj_set_default_decoder_parameters(&parameters);
    if (!opj_setup_decoder(pCodec_, &parameters)) {
        opj_destroy_codec(pCodec_);
        return false;
    }

    opj_stream_t *pStream_ = opj_stream_create(1024, OPJ_TRUE);
    if (!pStream_) {
        opj_destroy_codec(pCodec_);
        return false;
    }
    mf->pabyData = buf;
    mf->nLength = len;
    mf->nCurPos = 0;
    opj_stream_set_user_data_length(pStream_, len);
    opj_stream_set_read_function(pStream_, ReadCallback);
    opj_stream_set_seek_function(pStream_, SeekCallback);
    opj_stream_set_skip_function(pStream_, SkipCallback);
    opj_stream_set_user_data(pStream_, mf, NULL);

    opj_image_t *img = NULL;
    if (!opj_read_header(pStream_, pCodec_, &img)) {
        opj_stream_destroy(pStream_);
        opj_destroy_codec(pCodec_);
        if (img) opj_image_destroy(img);
        return false;
    }
    *pCodec = pCodec_; *pStream = pStream_; *pImage = img;
    return true;
}

static void Close(opj_codec_t *c, opj_stream_t *s, opj_image_t *i)
{
    if (s) opj_stream_destroy(s);
    if (c) opj_destroy_codec(c);
    if (i) opj_image_destroy(i);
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

    /* ---- Route 1: tile-by-tile API (opj_read_tile_header / opj_decode_tile_data).
       This reaches opj_j2k_decode_tile directly (and opj_jp2_decode_tile for JP2),
       with decode bounds taken from the private image instead of the output image. */
    {
        MemFile mf;
        opj_codec_t *codec; opj_stream_t *stream; opj_image_t *image;
        if (Open(eCodecFormat, buf, len, &mf, &codec, &stream, &image)) {
            OPJ_UINT32 width = image->x1 - image->x0;
            OPJ_UINT32 height = image->y1 - image->y0;
            bool ok = true;
            if (width > 1024 || height > 1024) {
                OPJ_UINT32 w2 = width > 1024 ? 1024 : width;
                OPJ_UINT32 h2 = height > 1024 ? 1024 : height;
                ok = opj_set_decode_area(codec, image,
                                         (OPJ_INT32)image->x0, (OPJ_INT32)image->y0,
                                         (OPJ_INT32)(image->x0 + w2),
                                         (OPJ_INT32)(image->y0 + h2)) != 0;
            }
            int nTiles = 0;
            while (ok && nTiles < 16) {
                OPJ_UINT32 tile_index = 0, data_size = 0, nb_comps = 0;
                OPJ_INT32 tx0, ty0, tx1, ty1;
                OPJ_BOOL go_on = OPJ_FALSE;
                if (!opj_read_tile_header(codec, stream, &tile_index, &data_size,
                                          &tx0, &ty0, &tx1, &ty1, &nb_comps,
                                          &go_on)) {
                    break;
                }
                if (!go_on) break;
                if (data_size > 64U * 1024U * 1024U) break;
                OPJ_BYTE *tile_buf = (OPJ_BYTE*)malloc(data_size ? data_size : 1);
                if (!tile_buf) break;
                OPJ_BOOL r = opj_decode_tile_data(codec, tile_index, tile_buf,
                                                  data_size, stream);
                free(tile_buf);
                if (!r) break;
                ++nTiles;
            }
            Close(codec, stream, image);
        }
    }

    /* ---- Route 2: reduced-resolution full decode (different numres into the DWT). */
    {
        MemFile mf;
        opj_codec_t *codec; opj_stream_t *stream; opj_image_t *image;
        if (Open(eCodecFormat, buf, len, &mf, &codec, &stream, &image)) {
            OPJ_UINT32 width = image->x1 - image->x0;
            OPJ_UINT32 height = image->y1 - image->y0;
            if ((OPJ_UINT64)width * height <= 1024U * 1024U &&
                    opj_set_decoded_resolution_factor(codec, 1)) {
                if (opj_decode(codec, stream, image)) {
                    opj_end_decompress(codec, stream);
                }
            }
            Close(codec, stream, image);
        }
    }

    /* ---- Anchor: reference-style decode with decode area. */
    {
        MemFile mf;
        opj_codec_t *codec; opj_stream_t *stream; opj_image_t *image;
        if (Open(eCodecFormat, buf, len, &mf, &codec, &stream, &image)) {
            OPJ_UINT32 width = image->x1 - image->x0;
            OPJ_UINT32 height = image->y1 - image->y0;
            if (width > 1024) width = 1024;
            if (height > 1024) height = 1024;
            if (opj_set_decode_area(codec, image,
                                    (OPJ_INT32)image->x0, (OPJ_INT32)image->y0,
                                    (OPJ_INT32)(image->x0 + width),
                                    (OPJ_INT32)(image->y0 + height))) {
                if (opj_decode(codec, stream, image)) {
                    opj_end_decompress(codec, stream);
                }
            }
            Close(codec, stream, image);
        }
    }

    return 0;
}