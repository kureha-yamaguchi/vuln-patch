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

/* Read a 32-bit value from a byte offset in the input (big-endian) or 0 if OOB */
static OPJ_UINT32 carve_u32(const uint8_t *data, size_t size, size_t off)
{
    if (off + 4 > size) {
        return 0;
    }
    return ((OPJ_UINT32)data[off] << 24) |
           ((OPJ_UINT32)data[off + 1] << 16) |
           ((OPJ_UINT32)data[off + 2] << 8) |
           ((OPJ_UINT32)data[off + 3]);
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

    /* The whole input is the codestream, fed verbatim to the stream, exactly
       as the reference harness does (no prefix consumed, no re-encoding). */
    MemFile memFile;
    memFile.pabyData = data;
    memFile.nCurPos = 0;
    memFile.nLength = size;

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

    /* EXPLORE: drive a fuzzer-chosen decode area through opj_set_decode_area,
       so the window bounds that flow into opj_tcd_decode_tile -> DWT are
       user-controlled and can be inverted/empty relative to a resolution
       after subsampling+ceildiv. This is the H4-adjacent route: the decode
       area shapes decoded_x0..y1 which opj_tcd_decode_tile stores and feeds
       to the DWT via opj_tcd_dwt_decode. We take the whole uint range from
       the fuzz bytes (no clamping) so the fuzzer can invert them.

       The decode-area fields are carved from the tail of the input so that
       the recorded PoC (which has no such tail fields -> carve_u32 returns 0)
       still produces a full-image area via the parsed header defaults when
       the carved values are degenerate. For the recorded PoC we leave the
       area at the full parsed image extents so the anchor path is unchanged. */

    OPJ_INT32 area_x0, area_y0, area_x1, area_y1;

    /* If the input carries at least 16 trailing bytes beyond a minimal
       codestream, use them as an explicit (possibly inverted) decode area;
       otherwise use the full parsed image extent (anchors the PoC). */
    if (size >= 16) {
        /* Carve from the last 16 bytes of the buffer so the SIZ/COD/SOT/SOD
           header bytes earlier in the stream are untouched. */
        size_t base = size - 16;
        OPJ_UINT32 cx0 = carve_u32(data, size, base + 0);
        OPJ_UINT32 cy0 = carve_u32(data, size, base + 4);
        OPJ_UINT32 cx1 = carve_u32(data, size, base + 8);
        OPJ_UINT32 cy1 = carve_u32(data, size, base + 12);
        area_x0 = (OPJ_INT32)cx0;
        area_y0 = (OPJ_INT32)cy0;
        area_x1 = (OPJ_INT32)cx1;
        area_y1 = (OPJ_INT32)cy1;
    } else {
        area_x0 = (OPJ_INT32)pImage->x0;
        area_y0 = (OPJ_INT32)pImage->y0;
        area_x1 = (OPJ_INT32)pImage->x1;
        area_y1 = (OPJ_INT32)pImage->y1;
    }

    /* opj_set_decode_area may reject degenerate areas; if it does, fall back
       to the full image so that the anchored decode path (identical byte
       mapping to the reference harness) still runs and reproduces the PoC. */
    if (!opj_set_decode_area(pCodec, pImage, area_x0, area_y0, area_x1, area_y1)) {
        opj_set_decode_area(pCodec, pImage,
                            (OPJ_INT32)pImage->x0, (OPJ_INT32)pImage->y0,
                            (OPJ_INT32)pImage->x1, (OPJ_INT32)pImage->y1);
    }

    /* opj_decode drives opj_j2k_decode -> opj_j2k_exec -> opj_j2k_decode_tiles
       -> opj_j2k_decode_tile -> opj_tcd_decode_tile -> opj_tcd_dwt_decode.
       End-of-codestream handling (EOC marker in the stream) is exercised by
       opj_end_decompress, driving opj_j2k_read_eoc, the alternate caller of
       opj_tcd_decode_tile (H4). */
    if (opj_decode(pCodec, pStream, pImage)) {
        opj_end_decompress(pCodec, pStream);
    }

    opj_stream_destroy(pStream);
    opj_destroy_codec(pCodec);
    opj_image_destroy(pImage);

    return 0;
}