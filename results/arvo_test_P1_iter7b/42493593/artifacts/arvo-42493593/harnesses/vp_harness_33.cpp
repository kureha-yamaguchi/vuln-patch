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

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* Same byte-to-API mapping as the reference harness: whole buffer is the
       codestream, fed through an in-memory stream, codec chosen by magic. */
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

    /* carve an optional reduce factor from the trailing bytes, but keep it
       small so we usually still hit the full-resolution path that the PoC
       exercises; give the fuzzer the whole range via the carve. */
    if (size > 0) {
        parameters.cp_reduce = (OPJ_UINT32)(data[size - 1] & 0x0F);
    }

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
    memFile.nCurPos  = 0;
    memFile.nLength  = size;

    opj_stream_set_user_data(pStream, &memFile, NULL);
    opj_stream_set_user_data_length(pStream, (OPJ_UINT64)size);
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

    /* H5 route: the tile-decoder API (opj_read_tile_header /
       opj_decode_tile_data). Because this route never calls the whole-image
       opj_decode, p_j2k->m_output_image stays NULL and opj_j2k_decode_tile
       falls back to m_private_image (full tile dims) for the window bounds,
       feeding un-reconciled window geometry into opj_tcd_dwt_decode and the
       inverse DWT.  We still set the decode area to the full image (NULL-area
       semantics) so intersecting-tile selection matches the PoC. */

    /* Set the decode area to the full image extent, matching what a plain
       decode would use; opj_set_decode_area with the image bounds only
       influences which tiles intersect. */
    if (pImage &&
        !opj_set_decode_area(pCodec, pImage,
                             (OPJ_INT32)pImage->x0, (OPJ_INT32)pImage->y0,
                             (OPJ_INT32)pImage->x1, (OPJ_INT32)pImage->y1)) {
        opj_stream_destroy(pStream);
        opj_destroy_codec(pCodec);
        opj_image_destroy(pImage);
        return 0;
    }

    OPJ_BYTE* tile_buf = NULL;
    OPJ_UINT32 tile_buf_size = 0;

    int iter = 0;
    for (;;) {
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

        if (data_size > tile_buf_size) {
            OPJ_BYTE* nb = (OPJ_BYTE*)std::realloc(tile_buf, data_size);
            if (!nb) {
                break;
            }
            tile_buf = nb;
            tile_buf_size = data_size;
        }

        /* This drives execution into opj_j2k_decode_tile with
           m_output_image == NULL -> m_private_image bounds -> the inverse DWT
           partial/full tile window-extent computation that is the root cause. */
        if (!opj_decode_tile_data(pCodec, tile_index, tile_buf,
                                  data_size, pStream)) {
            break;
        }

        if (++iter > 16) {
            break;
        }
    }

    if (tile_buf) {
        std::free(tile_buf);
    }

    opj_end_decompress(pCodec, pStream);

    opj_stream_destroy(pStream);
    opj_destroy_codec(pCodec);
    opj_image_destroy(pImage);

    return 0;
}