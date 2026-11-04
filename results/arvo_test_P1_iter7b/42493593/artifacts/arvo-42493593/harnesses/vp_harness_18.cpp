#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "openjpeg.h"

/* H5: reach opj_j2k_decode_tile with m_output_image == NULL, i.e. via the
 * tile-decoder API (opj_read_tile_header + opj_decode_tile_data), the
 * "test_tile_decoder" style path. This makes l_image_for_bounds fall back to
 * m_private_image (full tile dims), a DIFFERENT bounds source than opj_decode
 * uses, feeding the same opj_tcd_decode_tile -> opj_tcd_dwt_decode ->
 * opj_dwt_decode_partial_tile with un-reconciled window geometry.
 *
 * Route-distinguishing public functions NOT called by accepted harnesses:
 *   opj_read_tile_header, opj_decode_tile_data.
 */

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

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* Anchor: keep the reference harness's byte-to-API mapping. The whole
     * (data,size) buffer is the J2K codestream, consumed through the in-memory
     * stream, exactly as the PoC expects. We only accept raw J2K here so the
     * fuzzer starts inside the right dialect; the embedded SIZ/COD geometry
     * (Xsiz/Ysiz/XOsiz/YOsiz, subsampling, numresolutions) is what controls
     * the vulnerable DWT window math and is fully owned by the fuzz bytes. */
    if (size < sizeof(jpc_header) ||
            memcmp(data, jpc_header, sizeof(jpc_header)) != 0) {
        return 0;
    }

    opj_codec_t* pCodec = opj_create_decompress(OPJ_CODEC_J2K);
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
    memFile.nLength = size;
    memFile.nCurPos = 0;

    opj_stream_set_user_data(pStream, &memFile, NULL);
    opj_stream_set_user_data_length(pStream, size);
    opj_stream_set_read_function(pStream, ReadCallback);
    opj_stream_set_seek_function(pStream, SeekCallback);
    opj_stream_set_skip_function(pStream, SkipCallback);

    opj_image_t* pImage = NULL;
    if (!opj_read_header(pStream, pCodec, &pImage)) {
        if (pImage) opj_image_destroy(pImage);
        opj_stream_destroy(pStream);
        opj_destroy_codec(pCodec);
        return 0;
    }
    if (!pImage) {
        opj_stream_destroy(pStream);
        opj_destroy_codec(pCodec);
        return 0;
    }

    /* Set the decode area to the full image. Critically, because we DO NOT call
     * opj_decode / opj_get_decoded_tile but instead drive the tile-reader API
     * below, p_j2k->m_output_image stays NULL, so opj_j2k_decode_tile uses
     * m_private_image (full tile dims) as the window-bounds source -- the H5
     * route, distinct from the opj_decode route the PoC exercised. */
    opj_set_decode_area(pCodec, pImage, 0, 0, 0, 0);

    /* Tile-decoder loop: opj_read_tile_header + opj_decode_tile_data.
     * These two public functions are NOT called by any accepted harness, so
     * this opens a new route into opj_j2k_decode_tile -> opj_tcd_decode_tile
     * -> opj_tcd_dwt_decode -> opj_dwt_decode_partial_tile. */
    OPJ_BYTE* pDecodeData = NULL;
    OPJ_UINT32 nDecodeDataAlloc = 0;

    for (int guard = 0; guard < 16; ++guard) {
        OPJ_UINT32 nTileIndex = 0;
        OPJ_UINT32 nRequiredSize = 0;
        OPJ_INT32 nX0 = 0, nY0 = 0, nX1 = 0, nY1 = 0;
        OPJ_UINT32 nNbComps = 0;
        OPJ_BOOL bGoOn = OPJ_FALSE;

        if (!opj_read_tile_header(pCodec, pStream,
                                  &nTileIndex, &nRequiredSize,
                                  &nX0, &nY0, &nX1, &nY1,
                                  &nNbComps, &bGoOn)) {
            break;
        }
        if (!bGoOn) {
            break;
        }

        /* Bound the intermediate buffer growth to keep per-input work small. */
        if (nRequiredSize == 0 || nRequiredSize > (64u * 1024u * 1024u)) {
            break;
        }

        if (nRequiredSize > nDecodeDataAlloc) {
            OPJ_BYTE* pNew = (OPJ_BYTE*)realloc(pDecodeData, nRequiredSize);
            if (!pNew) {
                break;
            }
            pDecodeData = pNew;
            nDecodeDataAlloc = nRequiredSize;
        }

        /* This is the anchored deep call: on the vulnerable build the DWT
         * window math overflows inside opj_dwt_decode_partial_tile reached
         * through this tile-reader path (m_output_image == NULL branch). */
        if (!opj_decode_tile_data(pCodec, nTileIndex,
                                  pDecodeData, nRequiredSize, pStream)) {
            break;
        }
    }

    free(pDecodeData);
    opj_end_decompress(pCodec, pStream);
    opj_image_destroy(pImage);
    opj_stream_destroy(pStream);
    opj_destroy_codec(pCodec);
    return 0;
}