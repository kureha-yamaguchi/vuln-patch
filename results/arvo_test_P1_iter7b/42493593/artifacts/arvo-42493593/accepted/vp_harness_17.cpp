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

    /* Carve a user decode-area selector from the last bytes of the input.
     * This drives the H4 route: opj_set_decode_area with a user-chosen
     * window makes opj_j2k_decode_tiles use the output-image bounds, and
     * a trailing EOC in the codestream drives the read_eoc tile path into
     * opj_tcd_decode_tile -> opj_tcd_dwt_decode -> partial-tile DWT.
     * We take bytes WITHOUT consuming any of the codestream prefix, so the
     * PoC bytes still flow into opj_decode exactly as the reference does. */
    OPJ_UINT32 sel = 0;
    if (size >= 4) {
        sel = ((OPJ_UINT32)data[size - 4] << 24) |
              ((OPJ_UINT32)data[size - 3] << 16) |
              ((OPJ_UINT32)data[size - 2] << 8)  |
              ((OPJ_UINT32)data[size - 1]);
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

    /* NEW ROUTE: feed a user-chosen decode area derived from the fuzz bytes.
     * Give libFuzzer the whole range (no clamp) so the window bounds can be
     * inverted/empty relative to a resolution after subsampling+ceildiv,
     * which is the controlling condition for the stated root cause.
     * The decode area is relative to the image header read above. */
    {
        OPJ_INT32 ax0, ay0, ax1, ay1;

        /* Base around the image extent, then perturb from the selector. */
        OPJ_INT32 ix0 = (OPJ_INT32)pImage->x0;
        OPJ_INT32 iy0 = (OPJ_INT32)pImage->y0;
        OPJ_INT32 ix1 = (OPJ_INT32)pImage->x1;
        OPJ_INT32 iy1 = (OPJ_INT32)pImage->y1;

        OPJ_INT32 dx = (OPJ_INT32)(OPJ_INT16)(sel & 0xFFFF);
        OPJ_INT32 dy = (OPJ_INT32)(OPJ_INT16)((sel >> 16) & 0xFFFF);

        ax0 = ix0 + (dx & 0x7);
        ay0 = iy0 + (dy & 0x7);
        ax1 = ix1 + dx;
        ay1 = iy1 + dy;

        if (ax0 < 0) ax0 = 0;
        if (ay0 < 0) ay0 = 0;
        if (ax1 < 0) ax1 = 0;
        if (ay1 < 0) ay1 = 0;

        /* Try user-chosen window first; if the library rejects it, fall
         * back to the whole image so the anchor PoC still reaches decode. */
        if (!opj_set_decode_area(pCodec, pImage, ax0, ay0, ax1, ay1)) {
            opj_set_decode_area(pCodec, pImage,
                                (OPJ_INT32)pImage->x0, (OPJ_INT32)pImage->y0,
                                (OPJ_INT32)pImage->x1, (OPJ_INT32)pImage->y1);
        }
    }

    /* ANCHOR: the recorded PoC crashes here exactly as the reference harness
     * does. opj_decode runs the J2K procedure list, including the EOC tile
     * path (opj_j2k_read_eoc) when the codestream ends with ffd9 after a
     * tile, driving opj_tcd_decode_tile -> opj_tcd_dwt_decode -> the
     * partial-tile DWT with the user-/header-derived window geometry. */
    if (opj_decode(pCodec, pStream, pImage)) {
        opj_end_decompress(pCodec, pStream);
    }

    opj_stream_destroy(pStream);
    opj_destroy_codec(pCodec);
    opj_image_destroy(pImage);

    return 0;
}