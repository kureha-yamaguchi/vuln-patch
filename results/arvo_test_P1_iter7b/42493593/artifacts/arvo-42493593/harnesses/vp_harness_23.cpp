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

static OPJ_SIZE_T ReadCallback(void* pBuffer, OPJ_SIZE_T nBytes,
                               void *pUserData)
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
    /* Keep the reference harness's codec-selection and byte-to-API mapping so
     * that the recorded PoC is a valid seed: the whole fuzz buffer is fed to
     * the decoder via the in-memory stream exactly as the reference harness. */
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

    /* EXPLORE: drive the tile-decoder API (test_tile_decoder style) instead of
     * opj_decode. This reaches opj_j2k_decode_tile with m_output_image == NULL,
     * so l_image_for_bounds falls back to m_private_image (full tile dims) -- a
     * different bounds source than opj_decode, feeding the same
     * opj_tcd_decode_tile -> opj_tcd_dwt_decode -> opj_dwt_decode_partial_tile.
     *
     * Carve the decode-area controlling fields from the tail of the fuzz input
     * and hand the full image-advertised range to opj_set_decode_area (no clamp
     * to "safe" values) so the window geometry is attacker-controlled. */
    if (pImage) {
        OPJ_UINT32 dx0 = pImage->x0;
        OPJ_UINT32 dy0 = pImage->y0;
        OPJ_UINT32 dx1 = pImage->x1;
        OPJ_UINT32 dy1 = pImage->y1;

        if (size >= 16) {
            const uint8_t* p = data + size - 16;
            OPJ_UINT32 a =
                ((OPJ_UINT32)p[0] << 24) | ((OPJ_UINT32)p[1] << 16) |
                ((OPJ_UINT32)p[2] << 8) | (OPJ_UINT32)p[3];
            OPJ_UINT32 b =
                ((OPJ_UINT32)p[4] << 24) | ((OPJ_UINT32)p[5] << 16) |
                ((OPJ_UINT32)p[6] << 8) | (OPJ_UINT32)p[7];
            OPJ_UINT32 c =
                ((OPJ_UINT32)p[8] << 24) | ((OPJ_UINT32)p[9] << 16) |
                ((OPJ_UINT32)p[10] << 8) | (OPJ_UINT32)p[11];
            OPJ_UINT32 d =
                ((OPJ_UINT32)p[12] << 24) | ((OPJ_UINT32)p[13] << 16) |
                ((OPJ_UINT32)p[14] << 8) | (OPJ_UINT32)p[15];
            /* Give the fuzzer the whole range: only override on a selector bit
             * so the PoC (which should go through the default-bounds path)
             * still reaches the anchored site unmodified. */
            if (p[0] & 1) {
                dx0 = a;
                dy0 = b;
                dx1 = c;
                dy1 = d;
            }
        }

        /* Setting the decode area is optional; a failure here is fine, the
         * reader still has valid default bounds and we continue. */
        opj_set_decode_area(pCodec, pImage, (OPJ_INT32)dx0, (OPJ_INT32)dy0,
                            (OPJ_INT32)dx1, (OPJ_INT32)dy1);
    }

    /* Tile-wise decode loop: opj_read_tile_header + opj_decode_tile_data.
     * This is the route that leaves m_output_image NULL. */
    OPJ_BYTE* tile_buf = NULL;
    OPJ_UINT32 tile_buf_size = 0;

    for (;;) {
        OPJ_UINT32 tile_index = 0;
        OPJ_UINT32 data_size = 0;
        OPJ_INT32 tx0 = 0, ty0 = 0, tx1 = 0, ty1 = 0;
        OPJ_UINT32 nb_comps = 0;
        OPJ_BOOL go_on = OPJ_FALSE;

        if (!opj_read_tile_header(pCodec, pStream, &tile_index, &data_size,
                                  &tx0, &ty0, &tx1, &ty1, &nb_comps, &go_on)) {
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

        if (!opj_decode_tile_data(pCodec, tile_index, tile_buf, data_size,
                                  pStream)) {
            break;
        }
    }

    if (tile_buf) {
        std::free(tile_buf);
    }

    opj_end_decompress(pCodec, pStream);

    opj_stream_destroy(pStream);
    opj_destroy_codec(pCodec);
    if (pImage) {
        opj_image_destroy(pImage);
    }

    return 0;
}