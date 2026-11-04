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

    /* ---- NEW ROUTE: tile-decoder API (opj_read_tile_header /
       opj_decode_tile_data) -------------------------------------------
       This reaches opj_j2k_decode_tile with m_output_image == NULL, so the
       bounds fall back to m_private_image (full tile dims) -- a different
       bounds source than opj_decode uses -- feeding the same
       opj_tcd_decode_tile -> opj_tcd_dwt_decode -> opj_dwt_decode_partial_tile
       with un-reconciled window geometry (sibling hypothesis H5/H4). */

    MemFile mf;
    mf.pabyData = data;
    mf.nCurPos  = 0;
    mf.nLength  = size;

    opj_codec_t* pCodec = opj_create_decompress(eCodecFormat);
    if (!pCodec) {
        return 0;
    }
    opj_set_info_handler(pCodec, InfoCallback, NULL);
    opj_set_warning_handler(pCodec, WarningCallback, NULL);
    opj_set_error_handler(pCodec, ErrorCallback, NULL);

    opj_dparameters_t parameters;
    opj_set_default_decoder_parameters(&parameters);

    /* Carve a reduce factor from the fuzz bytes: this changes numres passed
       to the DWT (resolution count vs tiny tile-component size), exactly one
       of the fields identified as controlling the root cause.  Do NOT clamp
       it -- let libFuzzer drive the whole range. */
    OPJ_UINT32 reduce = 0;
    if (size >= 2) {
        reduce = (OPJ_UINT32)(data[size - 1] & 0x0F);
    }
    parameters.cp_reduce = reduce;

    if (!opj_setup_decoder(pCodec, &parameters)) {
        opj_destroy_codec(pCodec);
        return 0;
    }

    opj_stream_t* pStream =
        opj_stream_create(1024 /* fixed buffer */, OPJ_TRUE /* read */);
    if (!pStream) {
        opj_destroy_codec(pCodec);
        return 0;
    }
    opj_stream_set_user_data(pStream, &mf, NULL);
    opj_stream_set_user_data_length(pStream, mf.nLength);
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

    /* Carve a user decode area from the fuzz bytes.  Passing a decode area
       and then driving the tile-decoder API (which ignores m_output_image)
       exercises the window-geometry reconciliation that is the root cause --
       user-chosen bounds can be inverted/empty relative to a resolution
       after subsampling+ceildiv.  Give the fuzzer the whole range; do not
       clamp to safe values. */
    if (pImage && size >= 10) {
        OPJ_INT32 dx0 = (OPJ_INT32)pImage->x0;
        OPJ_INT32 dy0 = (OPJ_INT32)pImage->y0;
        OPJ_INT32 dx1 = (OPJ_INT32)pImage->x1;
        OPJ_INT32 dy1 = (OPJ_INT32)pImage->y1;

        /* Perturb the decode area with bytes carved from the input so the
           window differences can wrap, without failing opj_set_decode_area's
           own validation most of the time. */
        OPJ_UINT32 ax0 = (OPJ_UINT32)(data[2]) | ((OPJ_UINT32)data[3] << 8);
        OPJ_UINT32 ay0 = (OPJ_UINT32)(data[4]) | ((OPJ_UINT32)data[5] << 8);
        OPJ_UINT32 ax1 = (OPJ_UINT32)(data[6]) | ((OPJ_UINT32)data[7] << 8);
        OPJ_UINT32 ay1 = (OPJ_UINT32)(data[8]) | ((OPJ_UINT32)data[9] << 8);

        OPJ_INT32 nx0 = dx0 + (OPJ_INT32)(ax0 & 0x7FFF);
        OPJ_INT32 ny0 = dy0 + (OPJ_INT32)(ay0 & 0x7FFF);
        OPJ_INT32 nx1 = dx1 - (OPJ_INT32)(ax1 & 0x7FFF);
        OPJ_INT32 ny1 = dy1 - (OPJ_INT32)(ay1 & 0x7FFF);

        /* opj_set_decode_area rejects clearly inverted ranges; keep ordered
           but still able to collapse to 1-pixel windows per resolution. */
        if (nx1 < nx0) nx1 = nx0;
        if (ny1 < ny0) ny1 = ny0;

        /* May fail validation; that's fine -- we proceed with the previously
           set (default/full) area in that case. */
        (void)opj_set_decode_area(pCodec, pImage, nx0, ny0, nx1, ny1);
    }

    /* Drive the tile-wise decode loop -- the route no accepted harness takes.
       opj_read_tile_header + opj_decode_tile_data reach
       opj_j2k_decode_tile with m_output_image == NULL -> opj_tcd_decode_tile
       -> opj_tcd_dwt_decode -> opj_dwt_decode_partial_tile. */
    OPJ_BYTE* pTileData = NULL;
    OPJ_UINT32 nTileDataAlloc = 0;

    int iter = 0;
    for (;;) {
        OPJ_UINT32 nTileIndex = 0;
        OPJ_UINT32 nReqSize = 0;
        OPJ_INT32 tx0 = 0, ty0 = 0, tx1 = 0, ty1 = 0;
        OPJ_UINT32 nComps = 0;
        OPJ_BOOL bGoOn = OPJ_FALSE;

        if (!opj_read_tile_header(pCodec, pStream,
                                  &nTileIndex, &nReqSize,
                                  &tx0, &ty0, &tx1, &ty1,
                                  &nComps, &bGoOn)) {
            break;
        }
        if (!bGoOn) {
            break;
        }

        if (nReqSize > nTileDataAlloc) {
            OPJ_BYTE* pNew = (OPJ_BYTE*)realloc(pTileData, nReqSize);
            if (!pNew) {
                break;
            }
            pTileData = pNew;
            nTileDataAlloc = nReqSize;
        }

        /* This is the anchored call that drives the fuzzed bytes into the
           DWT region via the tile-decoder path. */
        if (!opj_decode_tile_data(pCodec, nTileIndex,
                                  pTileData, nReqSize, pStream)) {
            break;
        }

        if (++iter > 16) {
            break;
        }
    }

    if (pTileData) {
        free(pTileData);
    }

    opj_end_decompress(pCodec, pStream);
    opj_stream_destroy(pStream);
    opj_destroy_codec(pCodec);
    if (pImage) {
        opj_image_destroy(pImage);
    }

    return 0;
}