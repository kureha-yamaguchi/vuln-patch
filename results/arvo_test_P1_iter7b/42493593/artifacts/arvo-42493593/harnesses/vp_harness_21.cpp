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
    memFile->nCurPos = nBytes;
    return OPJ_TRUE;
}

static OPJ_OFF_T SkipCallback(OPJ_OFF_T nBytes, void * pUserData)
{
    MemFile* memFile = (MemFile*)pUserData;
    memFile->nCurPos += nBytes;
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

    /* Keep the reference byte-to-API mapping: the entire (data,size) buffer is
     * fed to the stream exactly as-is via the memory read/seek/skip callbacks.
     * The divergence from the reference harness is that we DO NOT call
     * opj_decode(). Instead we drive the tile-decoder API path
     * (opj_read_header -> opj_set_decode_area -> opj_read_tile_header ->
     * opj_decode_tile_data). Via this path, m_output_image stays NULL inside
     * the library, so opj_j2k_decode_tile falls back to m_private_image for the
     * decode-area bounds (H5). This reaches opj_tcd_decode_tile ->
     * opj_tcd_dwt_decode -> opj_dwt_decode_partial_tile along a different
     * bounds source than the recorded PoC exercised. */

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

    opj_image_t* psImage = NULL;
    if (!opj_read_header(pStream, pCodec, &psImage)) {
        opj_stream_destroy(pStream);
        opj_destroy_codec(pCodec);
        if (psImage) {
            opj_image_destroy(psImage);
        }
        return 0;
    }
    if (!psImage) {
        opj_stream_destroy(pStream);
        opj_destroy_codec(pCodec);
        return 0;
    }

    /* Carve the decode-area corners from any trailing bytes so the fuzzer can
     * drive them across the full range (empty / inverted windows are the point
     * of H1/H5). If there are not enough trailing bytes, fall back to the full
     * image extent (NULL-area equivalent). */
    OPJ_INT32 da_x0 = (OPJ_INT32)psImage->x0;
    OPJ_INT32 da_y0 = (OPJ_INT32)psImage->y0;
    OPJ_INT32 da_x1 = (OPJ_INT32)psImage->x1;
    OPJ_INT32 da_y1 = (OPJ_INT32)psImage->y1;

    /* Use the very tail of the buffer, so we never disturb the codestream the
     * PoC relies on: the stream only reads what the parser needs. */
    if (size >= 16) {
        const uint8_t* tail = data + size - 16;
        OPJ_UINT32 ux0, uy0, ux1, uy1;
        memcpy(&ux0, tail + 0, 4);
        memcpy(&uy0, tail + 4, 4);
        memcpy(&ux1, tail + 8, 4);
        memcpy(&uy1, tail + 12, 4);
        /* Only override occasionally (gated on a tail byte) so the PoC seed and
         * its direct mutations still use the natural full-image bounds, while
         * the fuzzer can also explore user-chosen windows. */
        if ((tail[0] & 0x01) != 0) {
            da_x0 = (OPJ_INT32)ux0;
            da_y0 = (OPJ_INT32)uy0;
            da_x1 = (OPJ_INT32)ux1;
            da_y1 = (OPJ_INT32)uy1;
        }
    }

    /* opj_set_decode_area, in the tile-decoder path, only selects intersecting
     * tiles; full tile decoding still happens with m_private_image bounds. */
    if (!opj_set_decode_area(pCodec, psImage, da_x0, da_y0, da_x1, da_y1)) {
        /* Try once more with the natural full-image bounds to still reach the
         * tile loop with the PoC geometry. */
        if (!opj_set_decode_area(pCodec, psImage,
                                 (OPJ_INT32)psImage->x0,
                                 (OPJ_INT32)psImage->y0,
                                 (OPJ_INT32)psImage->x1,
                                 (OPJ_INT32)psImage->y1)) {
            opj_stream_destroy(pStream);
            opj_destroy_codec(pCodec);
            opj_image_destroy(psImage);
            return 0;
        }
    }

    /* Drive the tile-decoder loop: this is the H5 route into
     * opj_j2k_decode_tile with m_output_image == NULL. */
    for (int iter = 0; iter < 16; iter++) {
        OPJ_UINT32 tile_index = 0;
        OPJ_UINT32 data_size = 0;
        OPJ_INT32 tx0 = 0, ty0 = 0, tx1 = 0, ty1 = 0;
        OPJ_UINT32 nb_comps = 0;
        OPJ_BOOL go_on = OPJ_FALSE;

        if (!opj_read_tile_header(pCodec, pStream,
                                  &tile_index, &data_size,
                                  &tx0, &ty0, &tx1, &ty1,
                                  &nb_comps, &go_on)) {
            break;
        }
        if (!go_on) {
            break;
        }

        /* Sanity bound on the reported tile buffer size so we don't allocate
         * absurd amounts on our side; the library's own geometry is what we're
         * testing, not our scratch buffer. */
        if (data_size == 0 || data_size > (OPJ_UINT32)(256 * 1024 * 1024)) {
            break;
        }

        OPJ_BYTE* tile_buf = (OPJ_BYTE*)malloc(data_size);
        if (!tile_buf) {
            break;
        }

        /* This drives opj_j2k_decode_tile -> opj_tcd_decode_tile ->
         * opj_tcd_dwt_decode -> opj_dwt_decode_partial_tile with bounds taken
         * from m_private_image (full tile dims), the H5 bounds source. */
        OPJ_BOOL ok = opj_decode_tile_data(pCodec, tile_index,
                                           tile_buf, data_size, pStream);
        free(tile_buf);
        if (!ok) {
            break;
        }
    }

    opj_end_decompress(pCodec, pStream);

    opj_stream_destroy(pStream);
    opj_destroy_codec(pCodec);
    opj_image_destroy(psImage);

    return 0;
}