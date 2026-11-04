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

    /* Keep the PoC byte-to-API mapping identical to the reference harness:
       the whole (data,size) buffer is fed to the stream read callback with
       no prefix consumed and no re-encoding. */
    MemFile memFile;
    memFile.pabyData = data;
    memFile.nCurPos = 0;
    memFile.nLength = size;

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

    /* ---- NEW ROUTE ----
       Instead of opj_decode (full image decode, already covered), drive the
       same parsed codestream state through the public per-tile decoding API:
       opj_set_decode_area over the full image, then a loop of
       opj_read_tile_header + opj_decode_tile_data. This enters
       opj_j2k_decode_tile with a non-NULL p_data (the tile data buffer),
       exercising opj_tcd_update_tile_data and reaching the same
       opj_dwt_decode_partial_tile / opj_tcd_dwt_decode region along a path
       that opj_decode never walks (m_output_image == NULL fallback to full
       tile dimensions). */

    /* Establish decode area; failure is fine, continue to tile loop. */
    opj_set_decode_area(pCodec, pImage,
                        (OPJ_INT32)pImage->x0, (OPJ_INT32)pImage->y0,
                        (OPJ_INT32)pImage->x1, (OPJ_INT32)pImage->y1);

    /* Buffer for tile data; grows as needed. */
    OPJ_BYTE* pTileData = NULL;
    OPJ_UINT32 nTileBufSize = 0;

    int nIters = 0;
    for (;;) {
        OPJ_UINT32 nTileIndex = 0;
        OPJ_UINT32 nReqSize = 0;
        OPJ_INT32 nX0 = 0, nY0 = 0, nX1 = 0, nY1 = 0;
        OPJ_UINT32 nCompsTile = 0;
        OPJ_BOOL bGoOn = OPJ_FALSE;

        if (!opj_read_tile_header(pCodec, pStream, &nTileIndex, &nReqSize,
                                  &nX0, &nY0, &nX1, &nY1,
                                  &nCompsTile, &bGoOn)) {
            break;
        }
        if (!bGoOn) {
            break;
        }

        /* Guard against absurd allocation requests from corrupted headers. */
        if (nReqSize == 0 || nReqSize > (OPJ_UINT32)(64 * 1024 * 1024)) {
            break;
        }

        if (nReqSize > nTileBufSize) {
            OPJ_BYTE* pNew = (OPJ_BYTE*)realloc(pTileData, nReqSize);
            if (!pNew) {
                break;
            }
            pTileData = pNew;
            nTileBufSize = nReqSize;
        }

        if (!opj_decode_tile_data(pCodec, nTileIndex, pTileData, nReqSize,
                                  pStream)) {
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