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
static const unsigned char jp2_box_jp[] = {0x6a, 0x50, 0x20, 0x20}; /* 'jP  ' */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    OPJ_CODEC_FORMAT eCodecFormat;
    if (size >= sizeof(jpc_header) &&
            memcmp(data, jpc_header, sizeof(jpc_header)) == 0) {
        eCodecFormat = OPJ_CODEC_J2K;
    } else if (size >= 4 + sizeof(jp2_box_jp) &&
               memcmp(data + 4, jp2_box_jp, sizeof(jp2_box_jp)) == 0) {
        eCodecFormat = OPJ_CODEC_JP2;
    } else {
        return 0;
    }

    opj_codec_t* pCodec = opj_create_decompress(eCodecFormat);
    if (!pCodec) {
        return 0;
    }

    opj_set_info_handler(pCodec, InfoCallback, NULL);
    opj_set_warning_handler(pCodec, WarningCallback, NULL);
    opj_set_error_handler(pCodec, ErrorCallback, NULL);

    opj_dparameters_t parameters;
    opj_set_default_decoder_parameters(&parameters);
    if (!opj_setup_decoder(pCodec, &parameters)) {
        opj_destroy_codec(pCodec);
        return 0;
    }

    opj_stream_t* pStream = opj_stream_create(1024, OPJ_TRUE);
    if (!pStream) {
        opj_destroy_codec(pCodec);
        return 0;
    }

    MemFile memFile;
    memFile.pabyData = data;
    memFile.nCurPos  = 0;
    memFile.nLength  = size;

    opj_stream_set_user_data_length(pStream, size);
    opj_stream_set_read_function(pStream, ReadCallback);
    opj_stream_set_seek_function(pStream, SeekCallback);
    opj_stream_set_skip_function(pStream, SkipCallback);
    opj_stream_set_user_data(pStream, &memFile, NULL);

    opj_image_t* pImage = NULL;
    if (!opj_read_header(pStream, pCodec, &pImage)) {
        opj_stream_destroy(pStream);
        opj_destroy_codec(pCodec);
        if (pImage) {
            opj_image_destroy(pImage);
        }
        return 0;
    }

    if (!pImage) {
        opj_stream_destroy(pStream);
        opj_destroy_codec(pCodec);
        return 0;
    }

    /* Restrict the decode area using some bytes carved from the tail of the
       input, so the fuzzer can vary the decoded_x0..y1 window that feeds
       opj_dwt_get_band_coordinates / opj_dwt_decode_partial_tile. This exercises
       the touched coordinate arithmetic through the per-tile streaming API,
       a route none of the accepted (whole-image / get_decoded_tile) harnesses use. */
    {
        OPJ_INT32 ax0 = pImage->x0;
        OPJ_INT32 ay0 = pImage->y0;
        OPJ_INT32 ax1 = pImage->x1;
        OPJ_INT32 ay1 = pImage->y1;
        if (size >= 4 && ax1 > ax0 && ay1 > ay0) {
            OPJ_UINT32 w = (OPJ_UINT32)(ax1 - ax0);
            OPJ_UINT32 h = (OPJ_UINT32)(ay1 - ay0);
            OPJ_UINT32 dx = (OPJ_UINT32)data[size - 1] % (w ? w : 1);
            OPJ_UINT32 dy = (OPJ_UINT32)data[size - 2] % (h ? h : 1);
            OPJ_INT32 nx0 = ax0 + (OPJ_INT32)dx;
            OPJ_INT32 ny0 = ay0 + (OPJ_INT32)dy;
            /* best-effort; ignore failure and fall back to full area */
            (void)opj_set_decode_area(pCodec, pImage, nx0, ny0, ax1, ay1);
        }
    }

    /* Drive the streaming per-tile decode path:
       opj_read_tile_header -> opj_decode_tile_data ->
       opj_j2k_decode_tile (m_output_image == NULL) ->
       opj_tcd_decode_tile -> opj_tcd_dwt_decode -> opj_dwt_decode_partial_tile */
    OPJ_BYTE* pTileData = NULL;
    OPJ_UINT32 nTileDataAlloc = 0;

    for (int iter = 0; iter < 16; iter++) {
        OPJ_UINT32 nTileIndex = 0;
        OPJ_UINT32 nRequiredSize = 0;
        OPJ_INT32 nX0 = 0, nY0 = 0, nX1 = 0, nY1 = 0;
        OPJ_UINT32 nCompCount = 0;
        OPJ_BOOL bGoOn = OPJ_TRUE;

        if (!opj_read_tile_header(pCodec, pStream,
                                  &nTileIndex, &nRequiredSize,
                                  &nX0, &nY0, &nX1, &nY1,
                                  &nCompCount, &bGoOn)) {
            break;
        }
        if (!bGoOn) {
            break;
        }

        /* Guard against absurd allocation requests. */
        if (nRequiredSize == 0 || nRequiredSize > (OPJ_UINT32)(256 * 1024 * 1024)) {
            break;
        }

        if (nRequiredSize > nTileDataAlloc) {
            OPJ_BYTE* pNew = (OPJ_BYTE*)realloc(pTileData, nRequiredSize);
            if (!pNew) {
                break;
            }
            pTileData = pNew;
            nTileDataAlloc = nRequiredSize;
        }

        if (!opj_decode_tile_data(pCodec, nTileIndex,
                                  pTileData, nRequiredSize, pStream)) {
            break;
        }
    }

    opj_end_decompress(pCodec, pStream);

    if (pTileData) {
        free(pTileData);
    }
    opj_stream_destroy(pStream);
    opj_destroy_codec(pCodec);
    opj_image_destroy(pImage);

    return 0;
}