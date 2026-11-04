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
    memFile->nCurPos = (size_t)((OPJ_OFF_T)memFile->nCurPos + nBytes);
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

    /* Keep the PoC bytes-to-API mapping identical to the reference harness:
       the full (data, size) buffer is the codestream, fed through the memory
       stream read callback, no re-encoding. */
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

    opj_stream_set_user_data_length(pStream, size);
    opj_stream_set_read_function(pStream, ReadCallback);
    opj_stream_set_seek_function(pStream, SeekCallback);
    opj_stream_set_skip_function(pStream, SkipCallback);
    opj_stream_set_user_data(pStream, &memFile, NULL);

    opj_image_t* pImage = NULL;
    if (!opj_read_header(pStream, pCodec, &pImage)) {
        opj_stream_destroy(pStream);
        opj_destroy_codec(pCodec);
        if (pImage) {
            opj_image_destroy(pImage);
        }
        return 0;
    }

    /* NEW ROUTE: tile-by-tile streaming decode via the public
       opj_read_tile_header / opj_decode_tile_data API.
       This drives opj_j2k_decode_tile with p_data != NULL (through the
       read_tile_header path), exercising opj_tcd_update_tile_data after
       opj_tcd_decode_tile, i.e. a different public entry sequence into
       opj_dwt_decode_partial_tile than the opj_decode() whole-image path
       taken by the existing harnesses. */
    {
        /* Constrain the decode area from a couple of carved bytes so the
           window-of-interest coordinates (tcd->decoded_x0..y1) feeding
           opj_dwt_get_band_coordinates / opj_dwt_decode_partial_tile vary. */
        OPJ_UINT32 ok_area = 1;
        if (pImage) {
            OPJ_INT32 dx0 = (OPJ_INT32)pImage->x0;
            OPJ_INT32 dy0 = (OPJ_INT32)pImage->y0;
            OPJ_INT32 dx1 = (OPJ_INT32)pImage->x1;
            OPJ_INT32 dy1 = (OPJ_INT32)pImage->y1;

            /* Shrink the window using some input bytes to steer the
               partial-tile decode path. */
            if (size > 10) {
                OPJ_INT32 wspan = dx1 - dx0;
                OPJ_INT32 hspan = dy1 - dy0;
                if (wspan > 1) {
                    OPJ_INT32 shrink = (OPJ_INT32)(data[size - 1] % (OPJ_UINT32)wspan);
                    dx0 += shrink / 2;
                    dx1 -= shrink / 2;
                    if (dx1 <= dx0) { dx1 = dx0 + 1; }
                }
                if (hspan > 1) {
                    OPJ_INT32 shrink = (OPJ_INT32)(data[size - 2] % (OPJ_UINT32)hspan);
                    dy0 += shrink / 2;
                    dy1 -= shrink / 2;
                    if (dy1 <= dy0) { dy1 = dy0 + 1; }
                }
            }

            if (!opj_set_decode_area(pCodec, pImage, dx0, dy0, dx1, dy1)) {
                ok_area = 0;
            }
        } else {
            ok_area = 0;
        }

        if (ok_area) {
            OPJ_BOOL go_on = OPJ_TRUE;
            unsigned iter = 0;
            for (;;) {
                OPJ_UINT32 tile_index = 0;
                OPJ_UINT32 data_size = 0;
                OPJ_INT32 tx0 = 0, ty0 = 0, tx1 = 0, ty1 = 0;
                OPJ_UINT32 nb_comps = 0;

                if (!opj_read_tile_header(pCodec, pStream,
                                          &tile_index, &data_size,
                                          &tx0, &ty0, &tx1, &ty1,
                                          &nb_comps, &go_on)) {
                    break;
                }
                if (!go_on) {
                    break;
                }

                /* Sanity guard: avoid absurd allocations purely from a
                   garbage data_size; the library itself would still have
                   allocated internally where the bug lives. */
                if (data_size == 0 || data_size > (100u * 1024u * 1024u)) {
                    break;
                }

                OPJ_BYTE* tileBuf = (OPJ_BYTE*)malloc(data_size);
                if (!tileBuf) {
                    break;
                }

                /* opj_decode_tile_data -> opj_j2k_decode_tile (p_data != NULL)
                   -> opj_tcd_decode_tile -> opj_tcd_dwt_decode
                   -> opj_dwt_decode / opj_dwt_decode_real
                   -> opj_dwt_decode_partial_tile when a decode area is set. */
                OPJ_BOOL okTile = opj_decode_tile_data(pCodec, tile_index,
                                                       tileBuf, data_size,
                                                       pStream);
                free(tileBuf);

                if (!okTile) {
                    break;
                }

                if (++iter > 8u) {
                    break;
                }
            }

            opj_end_decompress(pCodec, pStream);
        }
    }

    if (pImage) {
        opj_image_destroy(pImage);
    }
    opj_stream_destroy(pStream);
    opj_destroy_codec(pCodec);

    return 0;
}