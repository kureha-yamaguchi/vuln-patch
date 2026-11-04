#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <limits.h>

#include "openjpeg.h"

#include <cstdlib>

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

static OPJ_CODEC_FORMAT DetectFormat(const uint8_t *buf, size_t len, OPJ_BOOL* ok)
{
    *ok = OPJ_TRUE;
    if (len >= sizeof(jpc_header) &&
            memcmp(buf, jpc_header, sizeof(jpc_header)) == 0) {
        return OPJ_CODEC_J2K;
    } else if (len >= 4 + sizeof(jp2_box_jp) &&
               memcmp(buf + 4, jp2_box_jp, sizeof(jp2_box_jp)) == 0) {
        return OPJ_CODEC_JP2;
    }
    *ok = OPJ_FALSE;
    return OPJ_CODEC_J2K;
}

static opj_stream_t* MakeStream(MemFile* memFile)
{
    opj_stream_t* pStream = opj_stream_create(1024, OPJ_TRUE);
    if (!pStream) {
        return NULL;
    }
    opj_stream_set_user_data(pStream, memFile, NULL);
    opj_stream_set_user_data_length(pStream, memFile->nLength);
    opj_stream_set_read_function(pStream, ReadCallback);
    opj_stream_set_seek_function(pStream, SeekCallback);
    opj_stream_set_skip_function(pStream, SkipCallback);
    return pStream;
}

/* ------------------------------------------------------------------ */
/* ROUTE H5 : tile-decoder API (opj_read_tile_header + opj_decode_tile_data) */
/*            m_output_image is NULL -> l_image_for_bounds falls back  */
/*            to m_private_image (full tile dims).                     */
/* ------------------------------------------------------------------ */
static void RunTileDecoderRoute(const uint8_t *data, size_t size)
{
    OPJ_BOOL ok;
    OPJ_CODEC_FORMAT eCodecFormat = DetectFormat(data, size, &ok);
    if (!ok) {
        return;
    }

    MemFile memFile;
    memFile.pabyData = data;
    memFile.nCurPos = 0;
    memFile.nLength = size;

    opj_stream_t* pStream = MakeStream(&memFile);
    if (!pStream) {
        return;
    }

    opj_codec_t* pCodec = opj_create_decompress(eCodecFormat);
    if (!pCodec) {
        opj_stream_destroy(pStream);
        return;
    }

    opj_set_info_handler(pCodec, InfoCallback, NULL);
    opj_set_warning_handler(pCodec, WarningCallback, NULL);
    opj_set_error_handler(pCodec, ErrorCallback, NULL);

    opj_dparameters_t parameters;
    opj_set_default_decoder_parameters(&parameters);
    if (!opj_setup_decoder(pCodec, &parameters)) {
        opj_destroy_codec(pCodec);
        opj_stream_destroy(pStream);
        return;
    }

    opj_image_t* pImage = NULL;
    if (!opj_read_header(pStream, pCodec, &pImage)) {
        opj_destroy_codec(pCodec);
        opj_stream_destroy(pStream);
        if (pImage) {
            opj_image_destroy(pImage);
        }
        return;
    }

    if (!pImage) {
        opj_destroy_codec(pCodec);
        opj_stream_destroy(pStream);
        return;
    }

    /* Set the decode area to the full image so opj_set_decode_area accepts it
       but m_output_image stays NULL (tile-decoder API path). */
    if (!opj_set_decode_area(pCodec, pImage,
                             (OPJ_INT32)pImage->x0, (OPJ_INT32)pImage->y0,
                             (OPJ_INT32)pImage->x1, (OPJ_INT32)pImage->y1)) {
        opj_destroy_codec(pCodec);
        opj_stream_destroy(pStream);
        opj_image_destroy(pImage);
        return;
    }

    OPJ_BYTE* tile_buf = NULL;
    OPJ_UINT32 tile_buf_size = 0;

    int iters = 0;
    for (;;) {
        OPJ_UINT32 tile_index = 0;
        OPJ_UINT32 data_size = 0;
        OPJ_INT32 x0 = 0, y0 = 0, x1 = 0, y1 = 0;
        OPJ_UINT32 nb_comps = 0;
        OPJ_BOOL go_on = OPJ_FALSE;

        if (!opj_read_tile_header(pCodec, pStream,
                                  &tile_index, &data_size,
                                  &x0, &y0, &x1, &y1,
                                  &nb_comps, &go_on)) {
            break;
        }
        if (!go_on) {
            break;
        }

        if (data_size > tile_buf_size) {
            OPJ_BYTE* nb = (OPJ_BYTE*)std::realloc(tile_buf, data_size);
            if (!nb) {
                break;
            }
            tile_buf = nb;
            tile_buf_size = data_size;
        }

        /* This drives opj_j2k_decode_tile with m_output_image == NULL,
           which falls back to m_private_image for the DWT window bounds. */
        if (!opj_decode_tile_data(pCodec, tile_index,
                                  tile_buf, data_size, pStream)) {
            break;
        }

        if (++iters > 64) {
            break;
        }
    }

    if (tile_buf) {
        std::free(tile_buf);
    }
    opj_destroy_codec(pCodec);
    opj_stream_destroy(pStream);
    opj_image_destroy(pImage);
}

/* ------------------------------------------------------------------ */
/* ANCHOR : the exact reference-harness route (opj_decode) so the      */
/*          recorded PoC crashes immediately on the vulnerable build.  */
/* ------------------------------------------------------------------ */
static void RunDecodeRoute(const uint8_t *data, size_t size)
{
    OPJ_BOOL ok;
    OPJ_CODEC_FORMAT eCodecFormat = DetectFormat(data, size, &ok);
    if (!ok) {
        return;
    }

    MemFile memFile;
    memFile.pabyData = data;
    memFile.nCurPos = 0;
    memFile.nLength = size;

    opj_stream_t* pStream = MakeStream(&memFile);
    if (!pStream) {
        return;
    }

    opj_codec_t* pCodec = opj_create_decompress(eCodecFormat);
    if (!pCodec) {
        opj_stream_destroy(pStream);
        return;
    }

    opj_set_info_handler(pCodec, InfoCallback, NULL);
    opj_set_warning_handler(pCodec, WarningCallback, NULL);
    opj_set_error_handler(pCodec, ErrorCallback, NULL);

    opj_dparameters_t parameters;
    opj_set_default_decoder_parameters(&parameters);
    if (!opj_setup_decoder(pCodec, &parameters)) {
        opj_destroy_codec(pCodec);
        opj_stream_destroy(pStream);
        return;
    }

    opj_image_t* pImage = NULL;
    if (!opj_read_header(pStream, pCodec, &pImage)) {
        opj_destroy_codec(pCodec);
        opj_stream_destroy(pStream);
        if (pImage) {
            opj_image_destroy(pImage);
        }
        return;
    }

    if (opj_decode(pCodec, pStream, pImage)) {
        opj_end_decompress(pCodec, pStream);
    }

    opj_destroy_codec(pCodec);
    opj_stream_destroy(pStream);
    if (pImage) {
        opj_image_destroy(pImage);
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 2) {
        return 0;
    }

    /* NEW ROUTE FIRST: tile-decoder API path (H5) where m_output_image is
       NULL and the DWT window bounds come from m_private_image. This drives
       the same parsed codestream state through a public entry point that no
       accepted harness has exercised. */
    RunTileDecoderRoute(data, size);

    /* ANCHOR: the reference-harness byte-to-API mapping via opj_decode, so the
       recorded PoC still reaches the known crash site on the vulnerable
       build. On the fixed build this runs to completion and the fuzzer keeps
       exploring the new route above. */
    RunDecodeRoute(data, size);

    return 0;
}