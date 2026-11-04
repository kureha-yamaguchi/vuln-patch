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

static opj_stream_t* CreateStream(MemFile* memFile)
{
    opj_stream_t* pStream = opj_stream_create(1024, OPJ_TRUE);
    if (!pStream) {
        return NULL;
    }
    opj_stream_set_user_data(pStream, memFile, NULL);
    opj_stream_set_user_data_length(pStream, memFile->nLength);
    opj_stream_set_read_function(pStream, ReadCallback);
    opj_stream_set_seek_function(pStream, SeekCallback);
    opj_stream_set_skip_function(pStream, SkipCallback);
    return pStream;
}

/*
 * ANCHOR path: run exactly the reference harness decode flow so the recorded
 * PoC crashes immediately on the vulnerable build.
 */
static void RunAnchorDecode(const uint8_t* buf, size_t len,
                            OPJ_CODEC_FORMAT eCodecFormat)
{
    MemFile memFile;
    memFile.pabyData = buf;
    memFile.nCurPos = 0;
    memFile.nLength = len;

    opj_codec_t* pCodec = opj_create_decompress(eCodecFormat);
    if (!pCodec) {
        return;
    }
    opj_set_info_handler(pCodec, InfoCallback, NULL);
    opj_set_warning_handler(pCodec, WarningCallback, NULL);
    opj_set_error_handler(pCodec, ErrorCallback, NULL);

    opj_dparameters_t parameters;
    opj_set_default_decoder_parameters(&parameters);
    if (!opj_setup_decoder(pCodec, &parameters)) {
        opj_destroy_codec(pCodec);
        return;
    }

    opj_stream_t* pStream = CreateStream(&memFile);
    if (!pStream) {
        opj_destroy_codec(pCodec);
        return;
    }

    opj_image_t* pImage = NULL;
    if (!opj_read_header(pStream, pCodec, &pImage)) {
        opj_stream_destroy(pStream);
        opj_destroy_codec(pCodec);
        if (pImage) opj_image_destroy(pImage);
        return;
    }

    /* full-image decode area -> this drives opj_j2k_decode -> decode_tiles ->
       opj_j2k_decode_tile -> opj_tcd_decode_tile -> opj_tcd_dwt_decode */
    if (opj_set_decode_area(pCodec, pImage,
                            pImage->x0, pImage->y0,
                            pImage->x1, pImage->y1)) {
        if (opj_decode(pCodec, pStream, pImage)) {
            opj_end_decompress(pCodec, pStream);
        }
    }

    opj_stream_destroy(pStream);
    opj_destroy_codec(pCodec);
    opj_image_destroy(pImage);
}

/*
 * EXPLORE path (H4 / H5): tile-wise decoder API.
 * opj_read_tile_header + opj_decode_tile_data reaches opj_j2k_decode_tile with
 * m_output_image == NULL, so l_image_for_bounds falls back to m_private_image
 * (full tile dims) -- a DIFFERENT bounds source into opj_tcd_decode_tile and
 * the same DWT window geometry. This exercises opj_read_tile_header and
 * opj_decode_tile_data, public entry points not called by any accepted harness.
 */
static void RunTileDecode(const uint8_t* buf, size_t len,
                          OPJ_CODEC_FORMAT eCodecFormat,
                          const uint8_t* ctrl, size_t ctrlLen)
{
    MemFile memFile;
    memFile.pabyData = buf;
    memFile.nCurPos = 0;
    memFile.nLength = len;

    opj_codec_t* pCodec = opj_create_decompress(eCodecFormat);
    if (!pCodec) {
        return;
    }
    opj_set_info_handler(pCodec, InfoCallback, NULL);
    opj_set_warning_handler(pCodec, WarningCallback, NULL);
    opj_set_error_handler(pCodec, ErrorCallback, NULL);

    opj_dparameters_t parameters;
    opj_set_default_decoder_parameters(&parameters);
    if (!opj_setup_decoder(pCodec, &parameters)) {
        opj_destroy_codec(pCodec);
        return;
    }

    opj_stream_t* pStream = CreateStream(&memFile);
    if (!pStream) {
        opj_destroy_codec(pCodec);
        return;
    }

    opj_image_t* pImage = NULL;
    if (!opj_read_header(pStream, pCodec, &pImage)) {
        opj_stream_destroy(pStream);
        opj_destroy_codec(pCodec);
        if (pImage) opj_image_destroy(pImage);
        return;
    }

    /* Carve a user-chosen decode area from control bytes so the window bounds
       are not just the full image -- this probes H1-style inverted/empty
       windows while still going through the tile API (m_output_image NULL). */
    if (ctrlLen >= 16 && pImage) {
        OPJ_UINT32 ax0, ay0, ax1, ay1;
        memcpy(&ax0, ctrl + 0, 4);
        memcpy(&ay0, ctrl + 4, 4);
        memcpy(&ax1, ctrl + 8, 4);
        memcpy(&ay1, ctrl + 12, 4);
        /* Give the library the raw range; it will intersect with tile grid. */
        opj_set_decode_area(pCodec, pImage,
                            (OPJ_INT32)ax0, (OPJ_INT32)ay0,
                            (OPJ_INT32)ax1, (OPJ_INT32)ay1);
    }

    for (int iter = 0; iter < 64; ++iter) {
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
        if (data_size == 0 || data_size > (OPJ_UINT32)(64 * 1024 * 1024)) {
            break;
        }

        OPJ_BYTE* tile_buf = (OPJ_BYTE*)opj_malloc(data_size);
        if (!tile_buf) {
            break;
        }

        /* This reaches opj_j2k_decode_tile with m_output_image == NULL, hence
           opj_tcd_decode_tile with full-tile bounds from m_private_image,
           into opj_tcd_dwt_decode -> opj_dwt_decode_partial_tile. */
        OPJ_BOOL ok = opj_decode_tile_data(pCodec, tile_index,
                                           tile_buf, data_size, pStream);
        opj_free(tile_buf);
        if (!ok) {
            break;
        }
    }

    opj_end_decompress(pCodec, pStream);

    opj_stream_destroy(pStream);
    opj_destroy_codec(pCodec);
    opj_image_destroy(pImage);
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

    /* ANCHOR FIRST: feed the recorded PoC through the exact reference mapping,
       so the vulnerable build crashes immediately at the known site. */
    RunAnchorDecode(data, size, eCodecFormat);

    /* EXPLORE: on the fixed build the anchor returns; now drive the same bytes
       through the tile-wise decoder API (a route no accepted harness takes),
       reaching opj_tcd_decode_tile with a different (m_private_image) bounds
       source and a user decode area carved from the tail bytes. */
    RunTileDecode(data, size, eCodecFormat, data, size);

    return 0;
}