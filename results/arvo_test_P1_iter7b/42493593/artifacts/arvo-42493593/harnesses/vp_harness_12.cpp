#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "openjpeg.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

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
static const unsigned char jp2_box_jp[] = {0x6a, 0x50, 0x20, 0x20}; /* 'jP  ' */

static OPJ_CODEC_FORMAT DetectFormat(const uint8_t *buf, size_t len, int *ok)
{
    *ok = 1;
    if (len >= sizeof(jpc_header) &&
            memcmp(buf, jpc_header, sizeof(jpc_header)) == 0) {
        return OPJ_CODEC_J2K;
    } else if (len >= 4 + sizeof(jp2_box_jp) &&
               memcmp(buf + 4, jp2_box_jp, sizeof(jp2_box_jp)) == 0) {
        return OPJ_CODEC_JP2;
    }
    *ok = 0;
    return OPJ_CODEC_J2K;
}

static opj_stream_t* MakeStream(MemFile* mf, const uint8_t* buf, size_t len)
{
    mf->pabyData = buf;
    mf->nCurPos = 0;
    mf->nLength = len;
    opj_stream_t* stream = opj_stream_create(1024, OPJ_TRUE);
    if (!stream) return NULL;
    opj_stream_set_user_data(stream, mf, NULL);
    opj_stream_set_user_data_length(stream, len);
    opj_stream_set_read_function(stream, ReadCallback);
    opj_stream_set_seek_function(stream, SeekCallback);
    opj_stream_set_skip_function(stream, SkipCallback);
    return stream;
}

/* ------------------------------------------------------------------ */
/* Route A: the reference-harness path (keeps the PoC anchor alive).  */
/* ------------------------------------------------------------------ */
static void RunWholeImageDecode(const uint8_t *buf, size_t len,
                                OPJ_CODEC_FORMAT eCodecFormat)
{
    MemFile mf;
    opj_stream_t* stream = MakeStream(&mf, buf, len);
    if (!stream) return;

    opj_codec_t* codec = opj_create_decompress(eCodecFormat);
    if (!codec) {
        opj_stream_destroy(stream);
        return;
    }
    opj_set_info_handler(codec, InfoCallback, NULL);
    opj_set_warning_handler(codec, WarningCallback, NULL);
    opj_set_error_handler(codec, ErrorCallback, NULL);

    opj_dparameters_t parameters;
    opj_set_default_decoder_parameters(&parameters);
    if (!opj_setup_decoder(codec, &parameters)) {
        opj_destroy_codec(codec);
        opj_stream_destroy(stream);
        return;
    }

    opj_image_t* image = NULL;
    if (!opj_read_header(stream, codec, &image)) {
        opj_destroy_codec(codec);
        opj_stream_destroy(stream);
        if (image) opj_image_destroy(image);
        return;
    }

    if (image->x1 > 0 && image->y1 > 0 &&
        image->x1 - image->x0 < 10000 &&
        image->y1 - image->y0 < 10000) {
        if (opj_set_decode_area(codec, image,
                                (OPJ_INT32)image->x0, (OPJ_INT32)image->y0,
                                (OPJ_INT32)image->x1, (OPJ_INT32)image->y1)) {
            /* This is the anchor that re-finds the PoC on the vulnerable
               build: opj_decode -> opj_j2k_decode -> ... -> partial tile DWT */
            if (opj_decode(codec, stream, image)) {
                opj_end_decompress(codec, stream);
            }
        }
    }

    opj_image_destroy(image);
    opj_destroy_codec(codec);
    opj_stream_destroy(stream);
}

/* ------------------------------------------------------------------ */
/* Route B (NEW): tile-wise decode via opj_read_tile_header +         */
/* opj_decode_tile_data.  This reaches opj_j2k_decode_tile with       */
/* m_output_image == NULL, so l_image_for_bounds falls back to        */
/* m_private_image (full tile dims) -- a DIFFERENT bounds source into */
/* opj_tcd_decode_tile -> opj_tcd_dwt_decode than opj_decode uses.    */
/* Neither opj_read_tile_header nor opj_decode_tile_data is in the    */
/* already-called list, so this opens a genuinely new route.          */
/* ------------------------------------------------------------------ */
static void RunTileWiseDecode(const uint8_t *buf, size_t len,
                              OPJ_CODEC_FORMAT eCodecFormat,
                              OPJ_INT32 da_x0, OPJ_INT32 da_y0,
                              OPJ_INT32 da_x1, OPJ_INT32 da_y1)
{
    MemFile mf;
    opj_stream_t* stream = MakeStream(&mf, buf, len);
    if (!stream) return;

    opj_codec_t* codec = opj_create_decompress(eCodecFormat);
    if (!codec) {
        opj_stream_destroy(stream);
        return;
    }
    opj_set_info_handler(codec, InfoCallback, NULL);
    opj_set_warning_handler(codec, WarningCallback, NULL);
    opj_set_error_handler(codec, ErrorCallback, NULL);

    opj_dparameters_t parameters;
    opj_set_default_decoder_parameters(&parameters);
    if (!opj_setup_decoder(codec, &parameters)) {
        opj_destroy_codec(codec);
        opj_stream_destroy(stream);
        return;
    }

    opj_image_t* image = NULL;
    if (!opj_read_header(stream, codec, &image)) {
        opj_destroy_codec(codec);
        opj_stream_destroy(stream);
        if (image) opj_image_destroy(image);
        return;
    }

    /* Use a FUZZER-CONTROLLED decode area so the window geometry fed to
       the DWT is user-chosen (H1/H4 style), not whole-image-derived.
       Give libFuzzer the full range: do not clamp to "safe" values. */
    if (!opj_set_decode_area(codec, image, da_x0, da_y0, da_x1, da_y1)) {
        opj_image_destroy(image);
        opj_destroy_codec(codec);
        opj_stream_destroy(stream);
        return;
    }

    /* Tile-wise loop: opj_read_tile_header leaves m_output_image NULL,
       so opj_j2k_decode_tile uses m_private_image for bounds. */
    for (int iter = 0; iter < 8; ++iter) {
        OPJ_UINT32 tile_index = 0;
        OPJ_UINT32 data_size = 0;
        OPJ_INT32 tx0 = 0, ty0 = 0, tx1 = 0, ty1 = 0;
        OPJ_UINT32 nb_comps = 0;
        OPJ_BOOL go_on = OPJ_FALSE;

        if (!opj_read_tile_header(codec, stream, &tile_index, &data_size,
                                  &tx0, &ty0, &tx1, &ty1, &nb_comps, &go_on)) {
            break;
        }
        if (!go_on) {
            break;
        }
        if (data_size == 0 || data_size > (64u * 1024u * 1024u)) {
            break;
        }

        OPJ_BYTE* tile_buf = (OPJ_BYTE*)malloc(data_size);
        if (!tile_buf) {
            break;
        }

        /* This drives opj_j2k_decode_tile -> opj_tcd_decode_tile ->
           opj_tcd_dwt_decode -> opj_dwt_decode(_partial_tile) along the
           m_private_image bounds route (H4/H5). */
        if (!opj_decode_tile_data(codec, tile_index, tile_buf,
                                  data_size, stream)) {
            free(tile_buf);
            break;
        }
        free(tile_buf);
    }

    opj_end_decompress(codec, stream);

    opj_image_destroy(image);
    opj_destroy_codec(codec);
    opj_stream_destroy(stream);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    int ok = 0;
    OPJ_CODEC_FORMAT eCodecFormat = DetectFormat(data, size, &ok);
    if (!ok) {
        return 0;
    }

    /* --- ANCHOR: run the reference-harness whole-image path first so the
       recorded PoC crashes at the known site on the vulnerable build. --- */
    RunWholeImageDecode(data, size, eCodecFormat);

    /* --- EXPLORE: carve a fuzzer-controlled decode area from the TAIL of
       the input (so the PoC prefix driving the codestream is untouched)
       and drive the NEW tile-wise route with it. Full range, no clamp. --- */
    OPJ_INT32 da_x0 = 0, da_y0 = 0, da_x1 = 0, da_y1 = 0;
    if (size >= 16) {
        const uint8_t* t = data + (size - 16);
        OPJ_UINT32 u0 = (OPJ_UINT32)t[0] | ((OPJ_UINT32)t[1] << 8) |
                        ((OPJ_UINT32)t[2] << 16) | ((OPJ_UINT32)t[3] << 24);
        OPJ_UINT32 u1 = (OPJ_UINT32)t[4] | ((OPJ_UINT32)t[5] << 8) |
                        ((OPJ_UINT32)t[6] << 16) | ((OPJ_UINT32)t[7] << 24);
        OPJ_UINT32 u2 = (OPJ_UINT32)t[8] | ((OPJ_UINT32)t[9] << 8) |
                        ((OPJ_UINT32)t[10] << 16) | ((OPJ_UINT32)t[11] << 24);
        OPJ_UINT32 u3 = (OPJ_UINT32)t[12] | ((OPJ_UINT32)t[13] << 8) |
                        ((OPJ_UINT32)t[14] << 16) | ((OPJ_UINT32)t[15] << 24);
        da_x0 = (OPJ_INT32)(u0 & 0xFFFF);
        da_y0 = (OPJ_INT32)(u1 & 0xFFFF);
        da_x1 = (OPJ_INT32)(u2 & 0xFFFF);
        da_y1 = (OPJ_INT32)(u3 & 0xFFFF);
    }

    RunTileWiseDecode(data, size, eCodecFormat, da_x0, da_y0, da_x1, da_y1);

    return 0;
}