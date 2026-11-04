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

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* Keep the reference harness's byte-to-API mapping for the PoC: it is a raw
     * J2K codestream starting with 0xff 0x4f. We route it through the tile
     * decoder API (opj_read_tile_header / opj_decode_tile_data) so that
     * m_output_image is NULL and opj_j2k_decode_tile falls back to
     * m_private_image for bounds (H5). */
    if (size < sizeof(jpc_header)) {
        return 0;
    }
    if (memcmp(data, jpc_header, sizeof(jpc_header)) != 0) {
        return 0;
    }

    OPJ_CODEC_FORMAT eCodecFormat = OPJ_CODEC_J2K;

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

    if (!pImage) {
        opj_stream_destroy(pStream);
        opj_destroy_codec(pCodec);
        return 0;
    }

    /* Set a decode area. Carve the decode-area corners explicitly from any
     * trailing fuzz bytes so libFuzzer owns the full range of the bounds that
     * flow into the DWT window arithmetic. If there are no extra bytes we use
     * the image's own bounds (the common / PoC case). */
    OPJ_UINT32 x0 = pImage->x0;
    OPJ_UINT32 y0 = pImage->y0;
    OPJ_UINT32 x1 = pImage->x1;
    OPJ_UINT32 y1 = pImage->y1;

    /* Scan for a marker byte 0xAA in the input after the header region; if
     * present, consume the following 16 bytes as four big-endian uint32 corners
     * for the decode area, letting the fuzzer drive inverted/empty windows. */
    {
        size_t probe = size;
        if (probe >= 16) {
            /* Use the last 16 bytes of the input, but only if the 17th-from-end
             * byte is the sentinel, so unmutated PoC keeps image bounds. */
            if (size >= 17 && data[size - 17] == 0xAA) {
                const uint8_t* p = data + size - 16;
                x0 = ((OPJ_UINT32)p[0] << 24) | ((OPJ_UINT32)p[1] << 16) |
                     ((OPJ_UINT32)p[2] << 8) | (OPJ_UINT32)p[3];
                y0 = ((OPJ_UINT32)p[4] << 24) | ((OPJ_UINT32)p[5] << 16) |
                     ((OPJ_UINT32)p[6] << 8) | (OPJ_UINT32)p[7];
                x1 = ((OPJ_UINT32)p[8] << 24) | ((OPJ_UINT32)p[9] << 16) |
                     ((OPJ_UINT32)p[10] << 8) | (OPJ_UINT32)p[11];
                y1 = ((OPJ_UINT32)p[12] << 24) | ((OPJ_UINT32)p[13] << 16) |
                     ((OPJ_UINT32)p[14] << 8) | (OPJ_UINT32)p[15];
            }
        }
    }

    /* opj_set_decode_area with an output image of NULL means the tile-decoder
     * path is used; this sets decoded_x0..y1 for intersection but full tile
     * decode is done with m_private_image bounds inside opj_j2k_decode_tile. */
    if (!opj_set_decode_area(pCodec, pImage, (OPJ_INT32)x0, (OPJ_INT32)y0,
                             (OPJ_INT32)x1, (OPJ_INT32)y1)) {
        opj_stream_destroy(pStream);
        opj_destroy_codec(pCodec);
        opj_image_destroy(pImage);
        return 0;
    }

    /* Drive the tile-reader API (test_tile_decoder style). Because we never
     * call opj_decode, m_output_image stays NULL, and opj_j2k_decode_tile
     * falls back to m_private_image for the bounds that feed the DWT window
     * arithmetic (the H5 route). */
    OPJ_INT32 tile_x0, tile_y0, tile_x1, tile_y1;
    OPJ_UINT32 nb_comps = 0;
    OPJ_UINT32 tile_index = 0;
    OPJ_UINT32 data_size = 0;
    OPJ_BOOL go_on = OPJ_TRUE;

    int guard = 0;
    while (guard++ < 16) {
        if (!opj_read_tile_header(pCodec, pStream, &tile_index, &data_size,
                                  &tile_x0, &tile_y0, &tile_x1, &tile_y1,
                                  &nb_comps, &go_on)) {
            break;
        }
        if (!go_on) {
            break;
        }

        /* Allocate a buffer for the tile data. data_size is library-reported;
         * clamp allocation to a sane upper bound so we don't OOM the harness
         * itself, but still pass the library the size it asked for. */
        if (data_size == 0 || data_size > (OPJ_UINT32)(64u * 1024u * 1024u)) {
            break;
        }

        OPJ_BYTE* pTileData = (OPJ_BYTE*)malloc(data_size);
        if (!pTileData) {
            break;
        }

        /* This drives opj_j2k_decode_tile -> opj_tcd_decode_tile ->
         * opj_tcd_dwt_decode -> opj_dwt_decode(_partial_tile) with the
         * m_private_image-derived bounds. */
        OPJ_BOOL ok = opj_decode_tile_data(pCodec, tile_index, pTileData,
                                           data_size, pStream);
        free(pTileData);

        if (!ok) {
            break;
        }
    }

    opj_end_decompress(pCodec, pStream);

    opj_stream_destroy(pStream);
    opj_destroy_codec(pCodec);
    opj_image_destroy(pImage);

    return 0;
}