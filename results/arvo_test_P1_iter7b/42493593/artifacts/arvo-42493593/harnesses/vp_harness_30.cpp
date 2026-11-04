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

static OPJ_CODEC_FORMAT DetectFormat(const uint8_t *buf, size_t len)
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

/*
 * ANCHOR: this is the reference-harness byte-to-API mapping. The recorded PoC
 * crashes here, through opj_decode (m_output_image != NULL ->
 * opj_j2k_decode_tiles whole-single-tile fast path -> opj_j2k_decode_tile ->
 * opj_tcd_decode_tile -> opj_tcd_dwt_decode -> opj_dwt_decode_partial_tile).
 */
static void RunDecode(const uint8_t *buf, size_t len, OPJ_CODEC_FORMAT fmt)
{
    MemFile mf;
    mf.pabyData = buf;
    mf.nCurPos = 0;
    mf.nLength = len;

    opj_codec_t* pCodec = opj_create_decompress(fmt);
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

    opj_stream_t* pStream = MakeStream(&mf);
    if (!pStream) {
        opj_destroy_codec(pCodec);
        return;
    }

    opj_image_t* pImage = NULL;
    if (!opj_read_header(pStream, pCodec, &pImage)) {
        opj_stream_destroy(pStream);
        opj_destroy_codec(pCodec);
        if (pImage) {
            opj_image_destroy(pImage);
        }
        return;
    }

    if (!opj_set_decode_area(pCodec, pImage, 0, 0, 0, 0)) {
        opj_stream_destroy(pStream);
        opj_destroy_codec(pCodec);
        opj_image_destroy(pImage);
        return;
    }

    if (opj_decode(pCodec, pStream, pImage)) {
        opj_end_decompress(pCodec, pStream);
    }

    opj_stream_destroy(pStream);
    opj_destroy_codec(pCodec);
    if (pImage) {
        opj_image_destroy(pImage);
    }
}

/*
 * H5 ROUTE: drive the SAME codestream through the tile-decoder public API
 * (opj_read_tile_header + opj_decode_tile_data). Because opj_decode is never
 * called here, p_j2k->m_output_image is NULL and opj_j2k_decode_tile falls
 * back to m_private_image (full tile dims) for the DWT window bounds -- a
 * different bounds source than opj_decode feeds. Reaches opj_tcd_decode_tile
 * -> opj_tcd_dwt_decode -> opj_dwt_decode_partial_tile along the alternate
 * route named H5.
 */
static void RunTileDecoder(const uint8_t *buf, size_t len, OPJ_CODEC_FORMAT fmt,
                           OPJ_INT32 ax0, OPJ_INT32 ay0, OPJ_INT32 ax1, OPJ_INT32 ay1)
{
    MemFile mf;
    mf.pabyData = buf;
    mf.nCurPos = 0;
    mf.nLength = len;

    opj_codec_t* pCodec = opj_create_decompress(fmt);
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

    opj_stream_t* pStream = MakeStream(&mf);
    if (!pStream) {
        opj_destroy_codec(pCodec);
        return;
    }

    opj_image_t* pImage = NULL;
    if (!opj_read_header(pStream, pCodec, &pImage)) {
        opj_stream_destroy(pStream);
        opj_destroy_codec(pCodec);
        if (pImage) {
            opj_image_destroy(pImage);
        }
        return;
    }

    /* Carve a user decode area from the fuzz bytes; feed the whole range so the
     * fuzzer can invert/empty the window relative to a resolution after
     * subsampling and ceildiv. opj_set_decode_area here only selects
     * intersecting tiles; the tile-API still decodes full tile dims. */
    if (!opj_set_decode_area(pCodec, pImage, ax0, ay0, ax1, ay1)) {
        opj_stream_destroy(pStream);
        opj_destroy_codec(pCodec);
        opj_image_destroy(pImage);
        return;
    }

    OPJ_BYTE* tile_buf = NULL;
    OPJ_UINT32 tile_buf_size = 0;
    int guard = 0;

    for (;;) {
        OPJ_UINT32 tile_index = 0;
        OPJ_UINT32 data_size = 0;
        OPJ_INT32 tx0 = 0, ty0 = 0, tx1 = 0, ty1 = 0;
        OPJ_UINT32 nb_comps = 0;
        OPJ_BOOL go_on = OPJ_FALSE;

        if (!opj_read_tile_header(pCodec, pStream, &tile_index, &data_size,
                                  &tx0, &ty0, &tx1, &ty1, &nb_comps,
                                  &go_on)) {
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

        if (++guard > 64) {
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
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    OPJ_CODEC_FORMAT fmt = DetectFormat(data, size);
    if ((int)fmt < 0) {
        return 0;
    }

    /* ANCHOR FIRST: reproduce the recorded PoC exactly as the reference harness
     * does (whole-image opj_decode path). On the vulnerable build this crashes
     * immediately for the PoC; on the fixed build it returns and we go on to
     * exercise the H5 tile-decoder route below. */
    RunDecode(data, size, fmt);

    /* H5 EXPLORATION: same codestream bytes, driven through the tile-decoder
     * public API with a user-chosen decode area carved from the fuzz input.
     * This reaches opj_j2k_decode_tile with m_output_image == NULL. */
    OPJ_INT32 ax0 = 0, ay0 = 0, ax1 = 0, ay1 = 0;
    if (size >= 8) {
        OPJ_UINT32 v0 = ((OPJ_UINT32)data[0] << 8) | (OPJ_UINT32)data[1];
        OPJ_UINT32 v1 = ((OPJ_UINT32)data[2] << 8) | (OPJ_UINT32)data[3];
        OPJ_UINT32 v2 = ((OPJ_UINT32)data[4] << 8) | (OPJ_UINT32)data[5];
        OPJ_UINT32 v3 = ((OPJ_UINT32)data[6] << 8) | (OPJ_UINT32)data[7];
        ax0 = (OPJ_INT32)v0;
        ay0 = (OPJ_INT32)v1;
        ax1 = (OPJ_INT32)v2;
        ay1 = (OPJ_INT32)v3;
    }
    RunTileDecoder(data, size, fmt, ax0, ay0, ax1, ay1);

    return 0;
}