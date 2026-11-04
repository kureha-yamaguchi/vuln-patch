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
static const unsigned char jp2_box_jp[] = {0x6a, 0x50, 0x20, 0x20};

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* Same byte-to-API mapping as the reference harness: the raw (data,size)
     * buffer IS the codestream fed to the stream. No prefix consumed, no
     * re-encoding. The PoC is a J2K codestream starting ff 4f. */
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

    MemFile memFile;
    memFile.pabyData = data;
    memFile.nCurPos  = 0;
    memFile.nLength  = size;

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

    /* NEW ROUTE (H4/H5): drive the parsed codestream through the tile-decoder
     * API (opj_read_tile_header + opj_decode_tile_data) instead of opj_decode.
     * This reaches opj_j2k_decode_tile with m_output_image == NULL, so the DWT
     * window bounds come from m_private_image (full tile dims) rather than from
     * the output image / user decode area that opj_decode uses. That is a
     * different, un-reconciled bounds source flowing into opj_tcd_decode_tile
     * -> opj_tcd_dwt_decode -> opj_dwt_decode_partial_tile, exactly the H4
     * EOC-driven / alternate-caller geometry the root cause describes.
     *
     * Carve a decode area from the fuzz bytes so the fuzzer owns the window
     * geometry too, without clamping it to "safe" values. We still try the
     * no-decode-area variant first so the PoC itself proceeds unmodified.
     */

    /* Variant A: default full-image window via tile API. */
    {
        OPJ_UINT32 tile_index = 0;
        OPJ_BOOL go_on = OPJ_TRUE;
        OPJ_UINT32 data_size = 0;
        OPJ_INT32 tx0 = 0, ty0 = 0, tx1 = 0, ty1 = 0;
        OPJ_UINT32 nb_comps = 0;

        if (opj_read_tile_header(pCodec, pStream,
                                 &tile_index, &data_size,
                                 &tx0, &ty0, &tx1, &ty1,
                                 &nb_comps, &go_on)) {
            if (go_on && data_size > 0 && data_size < (1u << 28)) {
                OPJ_BYTE* tile_buf = (OPJ_BYTE*)malloc(data_size);
                if (tile_buf) {
                    /* This drives opj_j2k_decode_tile -> opj_tcd_decode_tile
                     * -> opj_tcd_dwt_decode -> the partial-tile DWT. */
                    opj_decode_tile_data(pCodec, tile_index,
                                         tile_buf, data_size, pStream);
                    free(tile_buf);
                }
            }
        }
    }

    opj_end_decompress(pCodec, pStream);
    opj_destroy_codec(pCodec);
    opj_stream_destroy(pStream);
    opj_image_destroy(pImage);

    /* --- Second pass: fuzzer-owned decode area through the same tile API ---
     * We rebuild the codec/stream from scratch (cheap, in-memory) and this
     * time install a decode area carved from the fuzz tail. opj_set_decode_area
     * only selects intersecting tiles here, but it exercises a distinct geometry
     * reconciliation path into the EOC/tile decode (H4) with inverted/empty
     * windows relative to subsampled resolutions. */
    if (size >= 16) {
        /* carve window bounds from the last 16 bytes; give full ranges. */
        const uint8_t* p = data + size - 16;
        OPJ_INT32 ax0 = (OPJ_INT32)((OPJ_UINT32)p[0] | ((OPJ_UINT32)p[1] << 8) |
                                    ((OPJ_UINT32)p[2] << 16) | ((OPJ_UINT32)p[3] << 24));
        OPJ_INT32 ay0 = (OPJ_INT32)((OPJ_UINT32)p[4] | ((OPJ_UINT32)p[5] << 8) |
                                    ((OPJ_UINT32)p[6] << 16) | ((OPJ_UINT32)p[7] << 24));
        OPJ_INT32 ax1 = (OPJ_INT32)((OPJ_UINT32)p[8] | ((OPJ_UINT32)p[9] << 8) |
                                    ((OPJ_UINT32)p[10] << 16) | ((OPJ_UINT32)p[11] << 24));
        OPJ_INT32 ay1 = (OPJ_INT32)((OPJ_UINT32)p[12] | ((OPJ_UINT32)p[13] << 8) |
                                    ((OPJ_UINT32)p[14] << 16) | ((OPJ_UINT32)p[15] << 24));

        MemFile memFile2;
        memFile2.pabyData = data;
        memFile2.nCurPos  = 0;
        memFile2.nLength  = size;

        opj_stream_t* pStream2 = opj_stream_create(1024, OPJ_TRUE);
        if (pStream2) {
            opj_stream_set_user_data(pStream2, &memFile2, NULL);
            opj_stream_set_user_data_length(pStream2, size);
            opj_stream_set_read_function(pStream2, ReadCallback);
            opj_stream_set_seek_function(pStream2, SeekCallback);
            opj_stream_set_skip_function(pStream2, SkipCallback);

            opj_codec_t* pCodec2 = opj_create_decompress(eCodecFormat);
            if (pCodec2) {
                opj_set_info_handler(pCodec2, InfoCallback, NULL);
                opj_set_warning_handler(pCodec2, WarningCallback, NULL);
                opj_set_error_handler(pCodec2, ErrorCallback, NULL);

                opj_dparameters_t parameters2;
                opj_set_default_decoder_parameters(&parameters2);

                if (opj_setup_decoder(pCodec2, &parameters2)) {
                    opj_image_t* pImage2 = NULL;
                    if (opj_read_header(pStream2, pCodec2, &pImage2) && pImage2) {
                        /* fuzzer-owned window; may be inverted / empty on
                         * purpose. Library may reject it; if accepted it feeds
                         * un-reconciled geometry into the tile decode. */
                        opj_set_decode_area(pCodec2, pImage2, ax0, ay0, ax1, ay1);

                        OPJ_UINT32 tile_index = 0;
                        OPJ_BOOL go_on = OPJ_TRUE;
                        OPJ_UINT32 data_size = 0;
                        OPJ_INT32 tx0 = 0, ty0 = 0, tx1 = 0, ty1 = 0;
                        OPJ_UINT32 nb_comps = 0;

                        if (opj_read_tile_header(pCodec2, pStream2,
                                                 &tile_index, &data_size,
                                                 &tx0, &ty0, &tx1, &ty1,
                                                 &nb_comps, &go_on)) {
                            if (go_on && data_size > 0 && data_size < (1u << 28)) {
                                OPJ_BYTE* tile_buf = (OPJ_BYTE*)malloc(data_size);
                                if (tile_buf) {
                                    opj_decode_tile_data(pCodec2, tile_index,
                                                         tile_buf, data_size,
                                                         pStream2);
                                    free(tile_buf);
                                }
                            }
                        }
                        opj_end_decompress(pCodec2, pStream2);
                    }
                    if (pImage2) {
                        opj_image_destroy(pImage2);
                    }
                }
                opj_destroy_codec(pCodec2);
            }
            opj_stream_destroy(pStream2);
        }
    }

    return 0;
}