#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <limits.h>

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
    /* Keep the reference harness's codec-format detection and byte mapping
       EXACTLY: the whole (data,size) is the codestream, no prefix consumed. */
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
    memFile.nCurPos = 0;
    memFile.nLength = size;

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

    /* H5 ROUTE: the tile-decoder API (test_tile_decoder style).
       We deliberately do NOT call opj_decode here. Instead we set a decode
       area and then drive opj_read_tile_header + opj_decode_tile_data per
       tile. Because this path never assigns p_j2k->m_output_image, the inner
       opj_j2k_decode_tile falls back to m_private_image (full tile dims) as
       l_image_for_bounds -- a DIFFERENT bounds source than opj_decode uses,
       feeding opj_tcd_decode_tile -> opj_tcd_dwt_decode ->
       opj_dwt_decode_partial_tile with un-reconciled window geometry. */

    /* Carve a decode area from trailing fuzz bytes so libFuzzer can drive the
       window bounds across the full range (H1-style inverted/empty windows),
       while leaving the PoC's own tail untouched falls back to full image. */
    if (pImage) {
        OPJ_INT32 ax0 = (OPJ_INT32)pImage->x0;
        OPJ_INT32 ay0 = (OPJ_INT32)pImage->y0;
        OPJ_INT32 ax1 = (OPJ_INT32)pImage->x1;
        OPJ_INT32 ay1 = (OPJ_INT32)pImage->y1;

        /* If there are extra bytes beyond the codestream, use them to perturb
           the decode area. This does not disturb the PoC parse path (it still
           parses the same codestream); it only changes the requested window
           so the fuzzer can explore inverted/empty windows. */
        if (size >= 16) {
            OPJ_UINT32 v0, v1, v2, v3;
            memcpy(&v0, data + size - 16, 4);
            memcpy(&v1, data + size - 12, 4);
            memcpy(&v2, data + size - 8, 4);
            memcpy(&v3, data + size - 4, 4);
            /* Only apply a non-default area for a subset of inputs, so the
               raw PoC (which should reproduce via m_private_image full dims)
               still drives the default area path. */
            if ((v0 & 1u) == 0u) {
                ax0 = (OPJ_INT32)(v0 >> 1);
                ay0 = (OPJ_INT32)v1;
                ax1 = (OPJ_INT32)v2;
                ay1 = (OPJ_INT32)v3;
            }
        }

        /* opj_set_decode_area in the tile-reader flow only determines which
           tiles intersect; full tile decode still happens. Give it the full
           carved range (do not clamp to safe values). */
        opj_set_decode_area(pCodec, pImage, ax0, ay0, ax1, ay1);

        /* Allocate a tile data buffer; opj_decode_tile_data fills it. */
        OPJ_BOOL go_on = OPJ_TRUE;
        OPJ_BYTE* tile_buf = NULL;
        OPJ_UINT32 tile_buf_size = 0;

        int iterations = 0;
        while (go_on && iterations < 16) {
            ++iterations;

            OPJ_UINT32 tile_index = 0;
            OPJ_UINT32 data_size = 0;
            OPJ_INT32 tx0 = 0, ty0 = 0, tx1 = 0, ty1 = 0;
            OPJ_UINT32 nb_comps = 0;

            if (!opj_read_tile_header(pCodec, pStream,
                                      &tile_index, &data_size,
                                      &tx0, &ty0, &tx1, &ty1,
                                      &nb_comps, &go_on)) {
                break;
            }
            if (!go_on) {
                break;
            }

            if (data_size == 0 || data_size > (OPJ_UINT32)(64 * 1024 * 1024)) {
                /* bail out on absurd sizes to keep the harness fast and avoid
                   OOM; the window-geometry overflow we probe does not need a
                   huge data buffer. */
                break;
            }

            if (data_size > tile_buf_size) {
                OPJ_BYTE* nb = (OPJ_BYTE*)realloc(tile_buf, data_size);
                if (!nb) {
                    break;
                }
                tile_buf = nb;
                tile_buf_size = data_size;
            }

            /* This is the anchored call: decode_tile_data drives
               opj_j2k_decode_tile -> opj_tcd_decode_tile ->
               opj_tcd_dwt_decode -> opj_dwt_decode_partial_tile with
               m_output_image == NULL (m_private_image bounds). */
            if (!opj_decode_tile_data(pCodec, tile_index,
                                      tile_buf, data_size, pStream)) {
                break;
            }
        }

        if (tile_buf) {
            free(tile_buf);
        }
    }

    opj_end_decompress(pCodec, pStream);

    opj_stream_destroy(pStream);
    opj_destroy_codec(pCodec);
    if (pImage) {
        opj_image_destroy(pImage);
    }

    return 0;
}