#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <limits.h>

#include "openjpeg.h"

#include <cstdlib>

/* ---- stream callbacks over an in-memory buffer (as in reference harness) ---- */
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

/*
 * H4 route: EOC-driven tile decode.
 *
 * The reference harness feeds (data,size) to the codec and calls opj_decode.
 * We keep exactly that byte-to-API mapping for the PoC: the whole input is
 * fed as the codestream, format is sniffed with the same jpc/jp2 headers,
 * the same decoder setup, the same opj_read_header, the same opj_set_decode_area.
 *
 * The NEW route: instead of (or before) the whole-image opj_decode, we drive
 * the codestream through the tile-wise public API
 *   opj_read_tile_header + opj_decode_tile_data
 * which reaches opj_j2k_decode_tile with m_output_image == NULL (falls back to
 * m_private_image full tile dims) and ultimately opj_tcd_decode_tile. When the
 * stream ends with an EOC (ffd9) marker, the tile-header/tile-data loop drives
 * the end-of-codestream handling, feeding un-reconciled window geometry into the
 * same DWT via a second code path (opj_j2k_read_eoc / opj_j2k_decode_tile).
 *
 * opj_read_tile_header / opj_decode_tile_data are public entry points not
 * called by any accepted harness.
 */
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

    /* ---- in-memory stream over the whole input (identical mapping) ---- */
    MemFile memFile;
    memFile.pabyData = data;
    memFile.nCurPos = 0;
    memFile.nLength = size;

    opj_stream_t* pStream = opj_stream_create(1024, OPJ_TRUE);
    if (!pStream) {
        return 0;
    }
    opj_stream_set_user_data(pStream, &memFile, NULL);
    opj_stream_set_user_data_length(pStream, size);
    opj_stream_set_read_function(pStream, ReadCallback);
    opj_stream_set_seek_function(pStream, SeekCallback);
    opj_stream_set_skip_function(pStream, SkipCallback);

    opj_codec_t* pCodec = opj_create_decompress(eCodecFormat);
    if (!pCodec) {
        opj_stream_destroy(pStream);
        return 0;
    }
    opj_set_info_handler(pCodec, InfoCallback, NULL);
    opj_set_warning_handler(pCodec, WarningCallback, NULL);
    opj_set_error_handler(pCodec, ErrorCallback, NULL);

    opj_dparameters_t parameters;
    opj_set_default_decoder_parameters(&parameters);
    if (!opj_setup_decoder(pCodec, &parameters)) {
        opj_destroy_codec(pCodec);
        opj_stream_destroy(pStream);
        return 0;
    }

    opj_image_t* pImage = NULL;
    if (!opj_read_header(pStream, pCodec, &pImage)) {
        opj_destroy_codec(pCodec);
        opj_stream_destroy(pStream);
        if (pImage) {
            opj_image_destroy(pImage);
        }
        return 0;
    }

    if (!pImage) {
        opj_destroy_codec(pCodec);
        opj_stream_destroy(pStream);
        return 0;
    }

    /* Keep a decode area so the window geometry (decoded_x0..y1) is in play,
       as in the reference harness. Use the full image bounds. */
    opj_set_decode_area(pCodec, pImage,
                        (OPJ_INT32)pImage->x0, (OPJ_INT32)pImage->y0,
                        (OPJ_INT32)pImage->x1, (OPJ_INT32)pImage->y1);

    /*
     * NEW ROUTE: tile-wise decode loop.
     * opj_read_tile_header -> opj_j2k_read_tile_header (and EOC handling),
     * opj_decode_tile_data -> opj_j2k_decode_tile -> opj_tcd_decode_tile
     * with m_output_image == NULL -> m_private_image full-tile bounds.
     */
    int iterations = 0;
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

        /* Guard against absurd allocation sizes from corrupt headers. */
        if (data_size == 0 || data_size > (64u * 1024u * 1024u)) {
            break;
        }

        OPJ_BYTE* tile_buf = (OPJ_BYTE*)std::malloc(data_size);
        if (!tile_buf) {
            break;
        }

        OPJ_BOOL ok = opj_decode_tile_data(pCodec, tile_index,
                                           tile_buf, data_size, pStream);
        std::free(tile_buf);

        if (!ok) {
            break;
        }

        if (++iterations > 16) {
            break;
        }
    }

    opj_end_decompress(pCodec, pStream);

    opj_destroy_codec(pCodec);
    opj_stream_destroy(pStream);
    opj_image_destroy(pImage);
    return 0;
}