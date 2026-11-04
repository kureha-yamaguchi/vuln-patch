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

/*
 * H4: opj_tcd_decode_tile via the EOC-driven tile path.
 *
 * The anchor is the exact reference-harness flow: detect codec, build an
 * in-memory stream over (data,size), opj_read_header + opj_decode. The PoC
 * takes the opj_decode -> opj_j2k_decode_tiles -> opj_j2k_decode_tile ->
 * opj_tcd_decode_tile -> opj_tcd_dwt_decode -> opj_dwt_decode_partial_tile
 * route and crashes there immediately on the vulnerable build.
 *
 * The new ROUTE for H4 is the tile-wise public API path:
 *   opj_read_header + opj_set_decode_area + opj_get_decoded_tile
 * which reaches opj_j2k_get_tile -> opj_j2k_decode_one_tile ->
 * opj_j2k_decode_tile -> opj_tcd_decode_tile with m_output_image possibly
 * NULL/full-tile bounds and the EOC path exercised by opj_j2k_read_eoc.
 * We carve a tile index from the fuzz bytes and give it the full range so
 * the EOC/read_eoc bounds source is driven with un-reconciled geometry.
 *
 * On the FIXED build (where the anchor crash is gone) the whole harness runs
 * and the fuzzer explores the opj_get_decoded_tile route from there.
 */

static OPJ_CODEC_FORMAT DetectFormat(const uint8_t* buf, size_t len)
{
    if (len >= sizeof(jpc_header) &&
            memcmp(buf, jpc_header, sizeof(jpc_header)) == 0) {
        return OPJ_CODEC_J2K;
    } else if (len >= 4 + sizeof(jp2_box_jp) &&
               memcmp(buf + 4, jp2_box_jp, sizeof(jp2_box_jp)) == 0) {
        return OPJ_CODEC_JP2;
    }
    return (OPJ_CODEC_FORMAT)-1;
}

static opj_stream_t* MakeStream(MemFile* mf, const uint8_t* buf, size_t len)
{
    mf->pabyData = buf;
    mf->nCurPos = 0;
    mf->nLength = len;

    opj_stream_t* pStream = opj_stream_create(OPJ_J2K_STREAM_CHUNK_SIZE, OPJ_TRUE);
    if (!pStream) {
        return NULL;
    }
    opj_stream_set_user_data(pStream, mf, NULL);
    opj_stream_set_user_data_length(pStream, len);
    opj_stream_set_read_function(pStream, ReadCallback);
    opj_stream_set_seek_function(pStream, SeekCallback);
    opj_stream_set_skip_function(pStream, SkipCallback);
    return pStream;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    OPJ_CODEC_FORMAT eCodecFormat = DetectFormat(data, size);
    if ((int)eCodecFormat == -1) {
        return 0;
    }

    /* ---- ANCHOR: reference-harness byte-to-API mapping ---------------- */
    /* This is the route the recorded PoC was shaped for. It must run first
     * and feed the bytes verbatim so the PoC crashes immediately on the
     * vulnerable build at opj_dwt_decode_partial_tile. */
    {
        MemFile mf;
        opj_stream_t* pStream = MakeStream(&mf, data, size);
        if (pStream) {
            opj_codec_t* pCodec = opj_create_decompress(eCodecFormat);
            if (pCodec) {
                opj_set_info_handler(pCodec, InfoCallback, NULL);
                opj_set_warning_handler(pCodec, WarningCallback, NULL);
                opj_set_error_handler(pCodec, ErrorCallback, NULL);

                opj_dparameters_t parameters;
                opj_set_default_decoder_parameters(&parameters);

                if (opj_setup_decoder(pCodec, &parameters)) {
                    opj_image_t* pImage = NULL;
                    if (opj_read_header(pStream, pCodec, &pImage) && pImage) {
                        /* Full-image decode: opj_decode -> ... ->
                         * opj_tcd_decode_tile -> opj_tcd_dwt_decode ->
                         * opj_dwt_decode_partial_tile (PoC crash site). */
                        if (opj_set_decode_area(pCodec, pImage,
                                                pImage->x0, pImage->y0,
                                                pImage->x1, pImage->y1)) {
                            if (opj_decode(pCodec, pStream, pImage)) {
                                opj_end_decompress(pCodec, pStream);
                            }
                        }
                    }
                    if (pImage) {
                        opj_image_destroy(pImage);
                    }
                }
                opj_destroy_codec(pCodec);
            }
            opj_stream_destroy(pStream);
        }
    }

    /* ---- EXPLORE (H4): tile-wise EOC-driven path -------------------- */
    /* opj_get_decoded_tile -> opj_j2k_get_tile -> opj_j2k_decode_one_tile
     * -> opj_j2k_decode_tile -> opj_tcd_decode_tile.  This is a distinct
     * route (opj_j2k_get_tile / opj_j2k_decode_one_tile not reached by the
     * opj_decode path above) whose bounds source and EOC handling differ,
     * flowing the same un-reconciled window geometry into the DWT.
     *
     * We carve the tile index from the fuzz bytes and give it the full
     * byte range so mutation can drive inconsistent tile selection. */
    {
        OPJ_UINT32 tile_index = 0;
        if (size >= 1) {
            tile_index = (OPJ_UINT32)data[size - 1];
        }

        MemFile mf;
        opj_stream_t* pStream = MakeStream(&mf, data, size);
        if (pStream) {
            opj_codec_t* pCodec = opj_create_decompress(eCodecFormat);
            if (pCodec) {
                opj_set_info_handler(pCodec, InfoCallback, NULL);
                opj_set_warning_handler(pCodec, WarningCallback, NULL);
                opj_set_error_handler(pCodec, ErrorCallback, NULL);

                opj_dparameters_t parameters;
                opj_set_default_decoder_parameters(&parameters);

                if (opj_setup_decoder(pCodec, &parameters)) {
                    opj_image_t* pImage = NULL;
                    if (opj_read_header(pStream, pCodec, &pImage) && pImage) {
                        /* Tile-wise decode route: this reaches
                         * opj_j2k_get_tile / opj_j2k_decode_one_tile and the
                         * opj_j2k_read_eoc end-of-codestream handling, a
                         * second caller of opj_tcd_decode_tile. */
                        opj_get_decoded_tile(pCodec, pStream, pImage, tile_index);
                    }
                    if (pImage) {
                        opj_image_destroy(pImage);
                    }
                }
                opj_destroy_codec(pCodec);
            }
            opj_stream_destroy(pStream);
        }
    }

    return 0;
}