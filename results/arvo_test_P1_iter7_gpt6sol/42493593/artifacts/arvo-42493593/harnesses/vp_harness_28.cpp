#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <limits.h>
#include "openjpeg.h"

#include <vector>

struct MemFile {
    const uint8_t *pabyData;
    size_t nCurPos;
    size_t nLength;
};

static void ErrorCallback(const char *, void *) {}
static void WarningCallback(const char *, void *) {}
static void InfoCallback(const char *, void *) {}

static OPJ_SIZE_T ReadCallback(void *buffer, OPJ_SIZE_T count, void *user)
{
    MemFile *file = static_cast<MemFile *>(user);
    if (file->nCurPos >= file->nLength)
        return static_cast<OPJ_SIZE_T>(-1);
    if (file->nCurPos + count >= file->nLength) {
        size_t available = file->nLength - file->nCurPos;
        memcpy(buffer, file->pabyData + file->nCurPos, available);
        file->nCurPos = file->nLength;
        return available;
    }
    if (count == 0)
        return static_cast<OPJ_SIZE_T>(-1);
    memcpy(buffer, file->pabyData + file->nCurPos, count);
    file->nCurPos += count;
    return count;
}

static OPJ_BOOL SeekCallback(OPJ_OFF_T offset, void *user)
{
    static_cast<MemFile *>(user)->nCurPos = offset;
    return OPJ_TRUE;
}

static OPJ_OFF_T SkipCallback(OPJ_OFF_T count, void *user)
{
    static_cast<MemFile *>(user)->nCurPos += count;
    return count;
}

static void Decode(const uint8_t *data, size_t size, OPJ_BOOL use_area)
{
    MemFile file = {data, 0, size};
    opj_dparameters_t parameters;
    opj_set_default_decoder_parameters(&parameters);

    opj_codec_t *codec = opj_create_decompress(OPJ_CODEC_J2K);
    if (!codec)
        return;

    opj_set_error_handler(codec, ErrorCallback, nullptr);
    opj_set_warning_handler(codec, WarningCallback, nullptr);
    opj_set_info_handler(codec, InfoCallback, nullptr);

    opj_stream_t *stream = nullptr;
    opj_image_t *image = nullptr;
    if (opj_setup_decoder(codec, &parameters)) {
        stream = opj_stream_create(1024, OPJ_TRUE);
        if (stream) {
            opj_stream_set_user_data(stream, &file, nullptr);
            opj_stream_set_user_data_length(stream, size);
            opj_stream_set_read_function(stream, ReadCallback);
            opj_stream_set_seek_function(stream, SeekCallback);
            opj_stream_set_skip_function(stream, SkipCallback);

            if (opj_read_header(stream, codec, &image) && image) {
                if (!use_area ||
                    opj_set_decode_area(codec, image, image->x0, image->y0,
                                        image->x1, image->y1)) {
                    if (opj_decode(codec, stream, image))
                        opj_end_decompress(codec, stream);
                }
            }
        }
    }

    if (image)
        opj_image_destroy(image);
    if (stream)
        opj_stream_destroy(stream);
    opj_destroy_codec(codec);
}

static uint32_t Big32(const uint8_t *p)
{
    return (uint32_t(p[0]) << 24) | (uint32_t(p[1]) << 16) |
           (uint32_t(p[2]) << 8) | uint32_t(p[3]);
}

static void Put16(std::vector<uint8_t> &out, uint32_t value)
{
    out.push_back(static_cast<uint8_t>(value >> 8));
    out.push_back(static_cast<uint8_t>(value));
}

static void Put32(std::vector<uint8_t> &out, uint32_t value)
{
    out.push_back(static_cast<uint8_t>(value >> 24));
    out.push_back(static_cast<uint8_t>(value >> 16));
    out.push_back(static_cast<uint8_t>(value >> 8));
    out.push_back(static_cast<uint8_t>(value));
}

static void DecodeSingleTileVariant(const uint8_t *data, size_t size)
{
    if (size < 64 || size > 4096)
        return;

    // Preserve the seed's SIZ dimensions and component sampling as fuzz
    // controls, but make the tile grid exactly one tile at the origin.
    const uint32_t width = Big32(data + 8);
    const uint32_t height = Big32(data + 12);
    const uint32_t components =
        (uint32_t(data[40]) << 8) | uint32_t(data[41]);
    if (!width || !height || components == 0 || components > 4 ||
        width > 262144 / height)
        return;

    std::vector<uint8_t> codestream;
    codestream.reserve(size + 128);
    Put16(codestream, 0xff4f); // SOC

    Put16(codestream, 0xff51); // SIZ
    Put16(codestream, 38 + 3 * components);
    Put16(codestream, 0);      // Rsiz
    Put32(codestream, width);  // Xsiz
    Put32(codestream, height); // Ysiz
    Put32(codestream, 0);      // XOsiz
    Put32(codestream, 0);      // YOsiz
    Put32(codestream, width);  // XTsiz
    Put32(codestream, height); // YTsiz
    Put32(codestream, 0);      // XTOsiz
    Put32(codestream, 0);      // YTOsiz
    Put16(codestream, components);
    for (uint32_t i = 0; i < components; ++i) {
        codestream.push_back(data[42 + 3 * i]); // precision/sign
        codestream.push_back(data[43 + 3 * i]); // XRsiz, unmodified
        codestream.push_back(data[44 + 3 * i]); // YRsiz, unmodified
    }

    Put16(codestream, 0xff52); // COD
    Put16(codestream, 12);
    codestream.push_back(0);        // no optional precinct bytes
    codestream.push_back(0);        // LRCP
    Put16(codestream, 1);           // one quality layer
    codestream.push_back(0);        // no MCT
    codestream.push_back(data[60]); // decomposition levels
    codestream.push_back(4);        // code-block width exponent
    codestream.push_back(4);        // code-block height exponent
    codestream.push_back(0);        // code-block style
    codestream.push_back(data[46]); // transform type

    Put16(codestream, 0xff5c); // QCD
    Put16(codestream, 4);
    codestream.push_back(0x40);
    codestream.push_back(0x40);

    Put16(codestream, 0xff90); // SOT
    Put16(codestream, 10);
    Put16(codestream, 0); // tile zero
    Put32(codestream, static_cast<uint32_t>(14 + size - 64 + 32));
    codestream.push_back(0); // first tile part
    codestream.push_back(1); // one tile part
    Put16(codestream, 0xff93); // SOD
    codestream.insert(codestream.end(), data + 64, data + size);
    codestream.insert(codestream.end(), 32, 0);
    Put16(codestream, 0xffd9); // EOC

    // With one tile, origin zero, full-image bounds and no reduction,
    // opj_decode can take opj_j2k_decode_tiles' NULL-output-buffer path.
    Decode(codestream.data(), codestream.size(), OPJ_FALSE);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    // Exercise the distinct single-tile path before the raw seed can fault.
    DecodeSingleTileVariant(data, size);

    // Do not consume a prefix or rebuild the recorded codestream: the
    // reference path receives the original bytes and original length.
    if (size >= 2 && data[0] == 0xff && data[1] == 0x4f) {
        Decode(data, size, OPJ_FALSE);
        Decode(data, size, OPJ_TRUE);
    }
    return 0;
}