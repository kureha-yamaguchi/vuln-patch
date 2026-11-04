#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "openjpeg.h"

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

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* Keep the reference harness's byte-to-API mapping: the raw (data,size)
     * is fed directly to the in-memory stream, codec format decided by the
     * same magic-byte sniff. No prefix is consumed, no re-encoding. */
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

    MemFile memFile;
    memFile.pabyData = data;
    memFile.nCurPos  = 0;
    memFile.nLength  = size;

    opj_stream_t* pStream = opj_stream_create(1024, OPJ_TRUE);
    if (!pStream) {
        opj_destroy_codec(pCodec);
        return 0;
    }
    opj_stream_set_user_data(pStream, &memFile, NULL);
    opj_stream_set_user_data_length(pStream, size);
    opj_stream_set_read_function(pStream, ReadCallback);
    opj_stream_set_seek_function(pStream, SeekCallback);
    opj_stream_set_skip_function(pStream, SkipCallback);

    opj_image_t* pImage = NULL;
    if (!opj_read_header(pStream, pCodec, &pImage)) {
        opj_stream_destroy(pStream);
        opj_destroy_codec(pCodec);
        if (pImage) {
            opj_image_destroy(pImage);
        }
        return 0;
    }

    /* NEW ROUTE (H4): drive the tile-wise decode API instead of opj_decode.
     * opj_set_decode_area with a NULL image (full area) followed by the
     * opj_read_tile_header / opj_decode_tile_data loop reaches
     * opj_j2k_decode_tile with m_output_image == NULL, so l_image_for_bounds
     * falls back to m_private_image (full tile dims) -- a different bounds
     * source than opj_decode uses, feeding the same opj_tcd_decode_tile ->
     * opj_tcd_dwt_decode -> opj_dwt_decode_partial_tile with un-reconciled
     * window geometry. This is the EOC-driven / tile-decoder style path. */
    if (!opj_set_decode_area(pCodec, pImage, 0, 0, 0, 0)) {
        opj_stream_destroy(pStream);
        opj_destroy_codec(pCodec);
        opj_image_destroy(pImage);
        return 0;
    }

    OPJ_BYTE* pTileData = NULL;
    OPJ_UINT32 nTileDataSize = 0;

    int nIters = 0;
    for (;;) {
        OPJ_UINT32 nTileIndex = 0;
        OPJ_UINT32 nReqSize   = 0;
        OPJ_INT32  nX0 = 0, nY0 = 0, nX1 = 0, nY1 = 0;
        OPJ_UINT32 nComps = 0;
        OPJ_BOOL   bGoOn = OPJ_FALSE;

        if (!opj_read_tile_header(pCodec, pStream,
                                  &nTileIndex, &nReqSize,
                                  &nX0, &nY0, &nX1, &nY1,
                                  &nComps, &bGoOn)) {
            break;
        }
        if (!bGoOn) {
            break;
        }

        if (nReqSize > nTileDataSize) {
            /* Cap to avoid huge allocation from a bogus size; the DWT overflow
             * is driven by geometry, not by this buffer's size. */
            if (nReqSize > (OPJ_UINT32)(64 * 1024 * 1024)) {
                break;
            }
            OPJ_BYTE* pNew = (OPJ_BYTE*)realloc(pTileData, nReqSize);
            if (!pNew) {
                break;
            }
            pTileData     = pNew;
            nTileDataSize = nReqSize;
        }

        /* This drives the tile data through opj_j2k_decode_tile ->
         * opj_tcd_decode_tile -> opj_tcd_dwt_decode on the m_private_image
         * bounds path. */
        if (!opj_decode_tile_data(pCodec, nTileIndex,
                                  pTileData, nReqSize, pStream)) {
            break;
        }

        if (++nIters > 16) {
            break;
        }
    }

    if (pTileData) {
        free(pTileData);
    }

    opj_end_decompress(pCodec, pStream);
    opj_stream_destroy(pStream);
    opj_destroy_codec(pCodec);
    opj_image_destroy(pImage);

    return 0;
}