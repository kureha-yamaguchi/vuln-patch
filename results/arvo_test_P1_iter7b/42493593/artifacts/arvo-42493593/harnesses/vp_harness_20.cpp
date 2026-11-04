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
static const unsigned char jp2_box_jp[] = {0x6a, 0x50, 0x20, 0x20}; /* 'jP  ' */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* Same byte-to-API mapping as the reference harness: the whole buffer is
     * the codestream fed through the memory stream. The PoC is a raw J2K
     * codestream starting with ff 4f, so take the J2K path. */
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
    memFile.nCurPos = 0;
    memFile.nLength = size;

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

    /* H5: drive the TILE-DECODER API. We intentionally do NOT call opj_decode.
     * opj_set_decode_area() here is only used to select intersecting tiles;
     * the tile-wise path leaves m_output_image == NULL inside the codec, so
     * opj_j2k_decode_tile falls back to m_private_image (full tile dims) as
     * the window bounds source. This is the bounds source the PoC path does
     * NOT exercise, and it still flows into opj_tcd_decode_tile ->
     * opj_tcd_dwt_decode -> opj_dwt_decode_partial_tile with un-reconciled
     * window geometry. */

    /* Carve a decode-area from the tail of the fuzz bytes so libFuzzer can
     * freely drive the window bounds (do not clamp to safe values). When
     * there aren't enough spare bytes, pass the full image area. */
    OPJ_INT32 da_x0 = 0, da_y0 = 0, da_x1 = 0, da_y1 = 0;
    if (size >= 16) {
        const uint8_t* p = data + size - 16;
        da_x0 = (OPJ_INT32)((p[0] << 24) | (p[1] << 16) | (p[2] << 8) | p[3]);
        da_y0 = (OPJ_INT32)((p[4] << 24) | (p[5] << 16) | (p[6] << 8) | p[7]);
        da_x1 = (OPJ_INT32)((p[8] << 24) | (p[9] << 16) | (p[10] << 8) | p[11]);
        da_y1 = (OPJ_INT32)((p[12] << 24) | (p[13] << 16) | (p[14] << 8) | p[15]);
    } else {
        da_x0 = (OPJ_INT32)pImage->x0;
        da_y0 = (OPJ_INT32)pImage->y0;
        da_x1 = (OPJ_INT32)pImage->x1;
        da_y1 = (OPJ_INT32)pImage->y1;
    }

    /* Setting the decode area is only used to select intersecting tiles in the
     * tile-reader path, but we still call it to mirror the real client flow
     * and to let the fuzzer vary which tiles are reached. If it fails (invalid
     * area), fall back to the full image so the anchor still fires. */
    if (!opj_set_decode_area(pCodec, pImage, da_x0, da_y0, da_x1, da_y1)) {
        opj_set_decode_area(pCodec, pImage,
                            (OPJ_INT32)pImage->x0, (OPJ_INT32)pImage->y0,
                            (OPJ_INT32)pImage->x1, (OPJ_INT32)pImage->y1);
    }

    OPJ_BYTE* pTileData = NULL;
    OPJ_UINT32 nTileDataAlloc = 0;

    /* Tile-wise decode loop: opj_read_tile_header + opj_decode_tile_data.
     * This is the test_tile_decoder style that keeps m_output_image NULL. */
    int nIter = 0;
    for (;;) {
        OPJ_UINT32 nTileIndex = 0;
        OPJ_UINT32 nRequiredSize = 0;
        OPJ_INT32 tx0 = 0, ty0 = 0, tx1 = 0, ty1 = 0;
        OPJ_UINT32 nCompsInTile = 0;
        OPJ_BOOL bGoOn = OPJ_TRUE;

        if (!opj_read_tile_header(pCodec, pStream,
                                  &nTileIndex, &nRequiredSize,
                                  &tx0, &ty0, &tx1, &ty1,
                                  &nCompsInTile, &bGoOn)) {
            break;
        }
        if (!bGoOn) {
            break;
        }

        /* Grow the destination buffer if the codec asks for more. */
        if (nRequiredSize == 0) {
            /* Nothing to read; still attempt a decode to drive the path with
             * a minimal buffer. */
            nRequiredSize = 1;
        }
        if (nRequiredSize > nTileDataAlloc) {
            OPJ_BYTE* pNew = (OPJ_BYTE*)realloc(pTileData, nRequiredSize);
            if (!pNew) {
                break;
            }
            pTileData = pNew;
            nTileDataAlloc = nRequiredSize;
        }

        /* This is the anchored call: it reaches opj_j2k_decode_tile with
         * m_output_image == NULL, which bottoms out in the partial-tile 5/3
         * DWT with the full-tile bounds. */
        if (!opj_decode_tile_data(pCodec, nTileIndex,
                                  pTileData, nRequiredSize, pStream)) {
            break;
        }

        if (++nIter > 64) {
            break;
        }
    }

    free(pTileData);

    opj_end_decompress(pCodec, pStream);
    opj_stream_destroy(pStream);
    opj_destroy_codec(pCodec);
    opj_image_destroy(pImage);

    return 0;
}