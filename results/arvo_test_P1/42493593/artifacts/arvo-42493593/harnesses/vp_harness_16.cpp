#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <limits.h>
#include "openjpeg.h"

#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

extern "C" int LLVMFuzzerInitialize(int* argc, char*** argv);
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *buf, size_t len);

static void ErrorCallback(const char *, void *) {}
static void WarningCallback(const char *, void *) {}
static void InfoCallback(const char *, void *) {}

int LLVMFuzzerInitialize(int* /*argc*/, char*** /*argv*/)
{
    return 0;
}

static const unsigned char jpc_header[] = {0xff, 0x4f};
static const unsigned char jp2_box_jp[] = {0x6a, 0x50, 0x20, 0x20}; /* 'jP  ' */

int LLVMFuzzerTestOneInput(const uint8_t *buf, size_t len)
{
    OPJ_CODEC_FORMAT eCodecFormat;
    if (len >= sizeof(jpc_header) &&
            memcmp(buf, jpc_header, sizeof(jpc_header)) == 0) {
        eCodecFormat = OPJ_CODEC_J2K;
    } else if (len >= 4 + sizeof(jp2_box_jp) &&
               memcmp(buf + 4, jp2_box_jp, sizeof(jp2_box_jp)) == 0) {
        eCodecFormat = OPJ_CODEC_JP2;
    } else {
        return 0;
    }

    /* New route: file-backed stream (opj_stream_create_default_file_stream)
     * instead of the user-callback memory stream. Bytes are written verbatim. */
    char path[] = "/tmp/opj_fuzz_XXXXXX";
    int fd = mkstemp(path);
    if (fd < 0) {
        return 0;
    }
    size_t off = 0;
    while (off < len) {
        ssize_t w = write(fd, buf + off, len - off);
        if (w <= 0) {
            close(fd);
            unlink(path);
            return 0;
        }
        off += (size_t)w;
    }
    close(fd);

    opj_codec_t* pCodec = opj_create_decompress(eCodecFormat);
    if (!pCodec) {
        unlink(path);
        return 0;
    }
    opj_set_info_handler(pCodec, InfoCallback, NULL);
    opj_set_warning_handler(pCodec, WarningCallback, NULL);
    opj_set_error_handler(pCodec, ErrorCallback, NULL);

    opj_dparameters_t parameters;
    opj_set_default_decoder_parameters(&parameters);
    opj_setup_decoder(pCodec, &parameters);

    opj_stream_t *pStream = opj_stream_create_default_file_stream(path, OPJ_TRUE);
    if (!pStream) {
        opj_destroy_codec(pCodec);
        unlink(path);
        return 0;
    }

    opj_image_t * psImage = NULL;
    if (!opj_read_header(pStream, pCodec, &psImage)) {
        opj_stream_destroy(pStream);
        opj_destroy_codec(pCodec);
        opj_image_destroy(psImage);
        unlink(path);
        return 0;
    }

    OPJ_UINT32 width = psImage->x1 - psImage->x0;
    OPJ_UINT32 height = psImage->y1 - psImage->y0;

    /* Use codestream info (new entry point) to get tile geometry */
    opj_codestream_info_v2_t* pCodeStreamInfo = opj_get_cstr_info(pCodec);
    OPJ_UINT32 nTileW = 0, nTileH = 0;
    if (pCodeStreamInfo) {
        nTileW = pCodeStreamInfo->tdx;
        nTileH = pCodeStreamInfo->tdy;
        opj_destroy_cstr_info(&pCodeStreamInfo);
    }

    if (width != 0 && psImage->numcomps != 0 &&
            (width > INT_MAX / psImage->numcomps ||
             height > INT_MAX / (width * psImage->numcomps) ||
             (OPJ_UINT64)nTileW * nTileH > 64U * 1024U * 1024U)) {
        opj_stream_destroy(pStream);
        opj_destroy_codec(pCodec);
        opj_image_destroy(psImage);
        unlink(path);
        return 0;
    }

    /* Restrict to a sub-window so partial tile decoding is exercised */
    OPJ_UINT32 x0 = psImage->x0, y0 = psImage->y0;
    OPJ_UINT32 x1 = (width > 1024) ? x0 + 1024 : psImage->x1;
    OPJ_UINT32 y1 = (height > 1024) ? y0 + 1024 : psImage->y1;
    if (opj_set_decode_area(pCodec, psImage, (OPJ_INT32)x0, (OPJ_INT32)y0,
                            (OPJ_INT32)x1, (OPJ_INT32)y1)) {
        if (opj_decode(pCodec, pStream, psImage)) {
            opj_end_decompress(pCodec, pStream);
        }
    }

    /* Another uncovered public entry point: codestream index after decode */
    opj_codestream_index_t* pIndex = opj_get_cstr_index(pCodec);
    if (pIndex) {
        opj_destroy_cstr_index(&pIndex);
    }

    opj_stream_destroy(pStream);
    opj_destroy_codec(pCodec);
    opj_image_destroy(psImage);
    unlink(path);
    return 0;
}