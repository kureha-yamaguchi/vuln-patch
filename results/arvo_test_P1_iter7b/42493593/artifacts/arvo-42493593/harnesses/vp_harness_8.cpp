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

/*
 * H4: opj_tcd_decode_tile reached via opj_j2k_read_eoc.
 *
 * The anchored route (identical byte-to-API mapping as the reference harness)
 * drives (data,size) through opj_decode on the raw J2K codestream, which
 * reaches opj_j2k_decode_tiles -> opj_j2k_decode_tile -> opj_tcd_decode_tile.
 *
 * To diverge and open the EOC-driven tile-decode route, we additionally issue
 * a per-tile decode via opj_get_decoded_tile on a freshly-parsed codec. That
 * second entry point selects a different bounds source (m_private_image vs.
 * m_output_image) and a different code path into opj_tcd_decode_tile, exercising
 * the same unchecked window geometry along a path the main opj_decode flow does
 * not take. The decode-area for the primary pass is also carved from the fuzz
 * bytes so the user-chosen window (H1-style control) is given to the library
 * un-clamped, feeding inverted/empty windows into opj_tcd_decode_tile.
 */

static opj_stream_t* MakeStream(MemFile* mf)
{
    opj_stream_t* pStream = opj_stream_create(1024, OPJ_TRUE);
    if (!pStream) {
        return NULL;
    }
    opj_stream_set_user_data(pStream, mf, NULL);
    opj_stream_set_user_data_length(pStream, mf->nLength);
    opj_stream_set_read_function(pStream, ReadCallback);
    opj_stream_set_seek_function(pStream, SeekCallback);
    opj_stream_set_skip_function(pStream, SkipCallback);
    return pStream;
}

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

    /* ---- Carve exploration control bytes from the TAIL, so the head of the
     * codestream (which the PoC shapes and which the library actually parses)
     * is preserved exactly. The reference harness passes the whole (data,size)
     * to the decode path; we do too. ---- */
    uint32_t da_x0 = 0, da_y0 = 0, da_x1 = 0, da_y1 = 0;
    uint32_t tile_index = 0;
    int use_decode_area = 0;
    int use_tile_decode = 0;
    if (size >= 21) {
        const uint8_t* ctl = data + size - 21;
        da_x0 = (uint32_t)ctl[0] | ((uint32_t)ctl[1] << 8) |
                ((uint32_t)ctl[2] << 16) | ((uint32_t)ctl[3] << 24);
        da_y0 = (uint32_t)ctl[4] | ((uint32_t)ctl[5] << 8) |
                ((uint32_t)ctl[6] << 16) | ((uint32_t)ctl[7] << 24);
        da_x1 = (uint32_t)ctl[8] | ((uint32_t)ctl[9] << 8) |
                ((uint32_t)ctl[10] << 16) | ((uint32_t)ctl[11] << 24);
        da_y1 = (uint32_t)ctl[12] | ((uint32_t)ctl[13] << 8) |
                ((uint32_t)ctl[14] << 16) | ((uint32_t)ctl[15] << 24);
        tile_index = (uint32_t)ctl[16] | ((uint32_t)ctl[17] << 8) |
                     ((uint32_t)ctl[18] << 16) | ((uint32_t)ctl[19] << 24);
        use_decode_area = (ctl[20] & 1);
        use_tile_decode = (ctl[20] & 2);
    }

    /* ================= PRIMARY ROUTE (anchored; whole-image decode) =========
     * Identical byte-to-API mapping as the reference harness: the full
     * (data,size) buffer is the codestream. This is the route the PoC was
     * shaped for and reaches opj_tcd_decode_tile via opj_j2k_decode_tile.
     */
    {
        opj_codec_t* pCodec = opj_create_decompress(eCodecFormat);
        if (pCodec) {
            opj_set_info_handler(pCodec, InfoCallback, NULL);
            opj_set_warning_handler(pCodec, WarningCallback, NULL);
            opj_set_error_handler(pCodec, ErrorCallback, NULL);

            opj_dparameters_t parameters;
            opj_set_default_decoder_parameters(&parameters);

            if (opj_setup_decoder(pCodec, &parameters)) {
                MemFile mf;
                mf.pabyData = data;
                mf.nCurPos = 0;
                mf.nLength = size;

                opj_stream_t* pStream = MakeStream(&mf);
                if (pStream) {
                    opj_image_t* pImage = NULL;
                    if (opj_read_header(pStream, pCodec, &pImage) && pImage) {
                        OPJ_BOOL ok = OPJ_TRUE;
                        if (use_decode_area) {
                            /* Give the library a user-chosen (possibly empty
                             * or inverted) window. Un-clamped on purpose:
                             * this is the controlling field the root cause
                             * names (decoded_x0..y1 flowing into the DWT
                             * window differences). */
                            ok = opj_set_decode_area(pCodec, pImage,
                                                     (OPJ_INT32)da_x0,
                                                     (OPJ_INT32)da_y0,
                                                     (OPJ_INT32)da_x1,
                                                     (OPJ_INT32)da_y1);
                        }
                        if (ok) {
                            if (opj_decode(pCodec, pStream, pImage)) {
                                opj_end_decompress(pCodec, pStream);
                            }
                        }
                    }
                    if (pImage) {
                        opj_image_destroy(pImage);
                    }
                    opj_stream_destroy(pStream);
                }
            }
            opj_destroy_codec(pCodec);
        }
    }

    /* ================= DIVERGENT ROUTE (per-tile decode) ====================
     * opj_get_decoded_tile reaches opj_j2k_get_tile -> opj_j2k_decode_one_tile
     * -> opj_j2k_decode_tile -> opj_tcd_decode_tile along a DIFFERENT caller
     * chain than opj_decode's opj_j2k_decode_tiles. The bounds source and
     * EOC/tile handling differ, so the same unchecked window geometry flows
     * into opj_tcd_decode_tile via a second route. This is the exploration the
     * fixed build runs end-to-end.
     */
    if (use_tile_decode) {
        opj_codec_t* pCodec = opj_create_decompress(eCodecFormat);
        if (pCodec) {
            opj_set_info_handler(pCodec, InfoCallback, NULL);
            opj_set_warning_handler(pCodec, WarningCallback, NULL);
            opj_set_error_handler(pCodec, ErrorCallback, NULL);

            opj_dparameters_t parameters;
            opj_set_default_decoder_parameters(&parameters);

            if (opj_setup_decoder(pCodec, &parameters)) {
                MemFile mf;
                mf.pabyData = data;
                mf.nCurPos = 0;
                mf.nLength = size;

                opj_stream_t* pStream = MakeStream(&mf);
                if (pStream) {
                    opj_image_t* pImage = NULL;
                    if (opj_read_header(pStream, pCodec, &pImage) && pImage) {
                        /* Decode a specific (fuzzer-chosen) tile; drives the
                         * opj_j2k_get_tile route into opj_tcd_decode_tile. */
                        if (opj_get_decoded_tile(pCodec, pStream, pImage,
                                                 tile_index)) {
                            opj_end_decompress(pCodec, pStream);
                        }
                    }
                    if (pImage) {
                        opj_image_destroy(pImage);
                    }
                    opj_stream_destroy(pStream);
                }
            }
            opj_destroy_codec(pCodec);
        }
    }

    return 0;
}