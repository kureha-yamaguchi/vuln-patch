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

/* Build a codec/stream pair for the given in-memory buffer. */
static opj_codec_t* make_codec(OPJ_CODEC_FORMAT fmt)
{
    opj_codec_t* codec = opj_create_decompress(fmt);
    if (!codec) {
        return NULL;
    }
    opj_set_info_handler(codec, InfoCallback, NULL);
    opj_set_warning_handler(codec, WarningCallback, NULL);
    opj_set_error_handler(codec, ErrorCallback, NULL);

    opj_dparameters_t parameters;
    opj_set_default_decoder_parameters(&parameters);
    if (!opj_setup_decoder(codec, &parameters)) {
        opj_destroy_codec(codec);
        return NULL;
    }
    return codec;
}

static opj_stream_t* make_stream(MemFile* mf)
{
    opj_stream_t* stream = opj_stream_create(1024, OPJ_TRUE);
    if (!stream) {
        return NULL;
    }
    opj_stream_set_user_data(stream, mf, NULL);
    opj_stream_set_user_data_length(stream, mf->nLength);
    opj_stream_set_read_function(stream, ReadCallback);
    opj_stream_set_seek_function(stream, SeekCallback);
    opj_stream_set_skip_function(stream, SkipCallback);
    return stream;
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

    /* ---------------------------------------------------------------- */
    /* Route H5: tile-decoder API (opj_read_tile_header + opj_decode_tile_data).
     * This leaves m_output_image == NULL, so opj_j2k_decode_tile falls back
     * to m_private_image for the decode bounds -- a DIFFERENT bounds source
     * than opj_decode uses.  The same window geometry then flows into
     * opj_tcd_decode_tile -> opj_tcd_dwt_decode -> opj_dwt_decode_partial_tile.
     * We feed the PoC bytes to opj_read_header exactly the way the reference
     * harness does, then drive the tile decoder.                         */
    {
        MemFile mf;
        mf.pabyData = data;
        mf.nCurPos = 0;
        mf.nLength = size;

        opj_codec_t* codec = make_codec(eCodecFormat);
        if (codec) {
            opj_stream_t* stream = make_stream(&mf);
            if (stream) {
                opj_image_t* image = NULL;
                if (opj_read_header(stream, codec, &image) && image) {
                    /* Select the whole image area so set_decode_area only
                     * determines intersecting tiles; full tile decoding is
                     * still performed through the tile-reader path. */
                    opj_set_decode_area(codec, image,
                                        (OPJ_INT32)image->x0,
                                        (OPJ_INT32)image->y0,
                                        (OPJ_INT32)image->x1,
                                        (OPJ_INT32)image->y1);

                    OPJ_BYTE* tile_buf = NULL;
                    OPJ_UINT32 tile_buf_size = 0;
                    int iterations = 0;

                    for (;;) {
                        OPJ_UINT32 tile_index = 0;
                        OPJ_UINT32 data_size = 0;
                        OPJ_INT32 tx0 = 0, ty0 = 0, tx1 = 0, ty1 = 0;
                        OPJ_UINT32 nb_comps = 0;
                        OPJ_BOOL go_on = OPJ_FALSE;

                        if (!opj_read_tile_header(codec, stream, &tile_index,
                                                  &data_size, &tx0, &ty0,
                                                  &tx1, &ty1, &nb_comps,
                                                  &go_on)) {
                            break;
                        }
                        if (!go_on) {
                            break;
                        }

                        if (data_size > tile_buf_size) {
                            OPJ_BYTE* nb = (OPJ_BYTE*)realloc(tile_buf,
                                                              data_size);
                            if (!nb) {
                                break;
                            }
                            tile_buf = nb;
                            tile_buf_size = data_size;
                        }

                        /* This drives opj_j2k_decode_tile with
                         * m_output_image == NULL -> opj_tcd_decode_tile ->
                         * opj_tcd_dwt_decode -> opj_dwt_decode_partial_tile. */
                        if (!opj_decode_tile_data(codec, tile_index, tile_buf,
                                                  data_size, stream)) {
                            break;
                        }

                        if (++iterations > 16) {
                            break;
                        }
                    }

                    if (tile_buf) {
                        free(tile_buf);
                    }
                }
                if (image) {
                    opj_image_destroy(image);
                }
                opj_stream_destroy(stream);
            }
            opj_destroy_codec(codec);
        }
    }

    /* ---------------------------------------------------------------- */
    /* Anchor: also drive the ORIGINAL whole-image decode path so that the
     * recorded PoC still reaches the crash site on the vulnerable build.
     * On the fixed build this returns cleanly and the fuzzer continues to
     * explore the H5 route above.                                        */
    {
        MemFile mf;
        mf.pabyData = data;
        mf.nCurPos = 0;
        mf.nLength = size;

        opj_codec_t* codec = make_codec(eCodecFormat);
        if (codec) {
            opj_stream_t* stream = make_stream(&mf);
            if (stream) {
                opj_image_t* image = NULL;
                if (opj_read_header(stream, codec, &image) && image) {
                    if (opj_set_decode_area(codec, image,
                                            (OPJ_INT32)image->x0,
                                            (OPJ_INT32)image->y0,
                                            (OPJ_INT32)image->x1,
                                            (OPJ_INT32)image->y1)) {
                        if (opj_decode(codec, stream, image)) {
                            opj_end_decompress(codec, stream);
                        }
                    }
                }
                if (image) {
                    opj_image_destroy(image);
                }
                opj_stream_destroy(stream);
            }
            opj_destroy_codec(codec);
        }
    }

    return 0;
}