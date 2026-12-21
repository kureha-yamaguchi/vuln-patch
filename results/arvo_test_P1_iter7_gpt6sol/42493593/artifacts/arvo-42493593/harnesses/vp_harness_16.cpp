#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <limits.h>
#include "openjpeg.h"

#include <vector>

struct MemFile {
    const uint8_t* pabyData;
    size_t nCurPos;
    size_t nLength;
};

static void ErrorCallback(const char*, void*) {}
static void WarningCallback(const char*, void*) {}
static void InfoCallback(const char*, void*) {}

static OPJ_SIZE_T ReadCallback(void* buffer, OPJ_SIZE_T bytes, void* user_data)
{
    MemFile* file = static_cast<MemFile*>(user_data);
    if (file->nCurPos >= file->nLength) {
        return static_cast<OPJ_SIZE_T>(-1);
    }
    if (file->nCurPos + bytes >= file->nLength) {
        const size_t count = file->nLength - file->nCurPos;
        memcpy(buffer, file->pabyData + file->nCurPos, count);
        file->nCurPos = file->nLength;
        return count;
    }
    if (bytes == 0) {
        return static_cast<OPJ_SIZE_T>(-1);
    }
    memcpy(buffer, file->pabyData + file->nCurPos, bytes);
    file->nCurPos += bytes;
    return bytes;
}

static OPJ_BOOL SeekCallback(OPJ_OFF_T bytes, void* user_data)
{
    static_cast<MemFile*>(user_data)->nCurPos = bytes;
    return OPJ_TRUE;
}

static OPJ_OFF_T SkipCallback(OPJ_OFF_T bytes, void* user_data)
{
    static_cast<MemFile*>(user_data)->nCurPos += bytes;
    return bytes;
}

static void Put16(std::vector<uint8_t>& out, uint32_t value)
{
    out.push_back(static_cast<uint8_t>(value >> 8));
    out.push_back(static_cast<uint8_t>(value));
}

static void Put32(std::vector<uint8_t>& out, uint32_t value)
{
    out.push_back(static_cast<uint8_t>(value >> 24));
    out.push_back(static_cast<uint8_t>(value >> 16));
    out.push_back(static_cast<uint8_t>(value >> 8));
    out.push_back(static_cast<uint8_t>(value));
}

static uint32_t Get32(const uint8_t* p)
{
    return (uint32_t(p[0]) << 24) | (uint32_t(p[1]) << 16) |
           (uint32_t(p[2]) << 8) | uint32_t(p[3]);
}

/* Construct a codestream whose sole tile exactly covers the image. Geometry,
 * component sampling, decomposition count, transform and packet bytes remain
 * controlled by the input; invalid settings are left for the decoder to reject.
 */
static std::vector<uint8_t> MakeSingleTile(const uint8_t* data, size_t size)
{
    std::vector<uint8_t> out;
    if (size < 65) {
        return out;
    }

    const uint32_t width = Get32(data + 8);
    const uint32_t height = Get32(data + 12);
    const unsigned components = data[41];
    if (!width || !height || !components || components > 4 ||
        size < 42 + 3 * components ||
        uint64_t(width) * height > 65536) {
        return out;
    }
    for (unsigned i = 0; i < components; ++i) {
        if (!data[43 + 3 * i] || !data[44 + 3 * i]) {
            return out;
        }
    }

    const uint8_t decompositions = data[61];
    const unsigned steps = 1 + 3 * unsigned(decompositions);

    Put16(out, 0xff4f);                         // SOC
    Put16(out, 0xff51);                         // SIZ
    Put16(out, 38 + 3 * components);
    Put16(out, 0);                              // Rsiz
    Put32(out, width);                          // Xsiz
    Put32(out, height);                         // Ysiz
    Put32(out, 0);                              // XOsiz
    Put32(out, 0);                              // YOsiz
    Put32(out, width);                          // XTsiz: exactly one tile
    Put32(out, height);                         // YTsiz
    Put32(out, 0);                              // XTOsiz
    Put32(out, 0);                              // YTOsiz
    Put16(out, components);
    for (unsigned i = 0; i < components; ++i) {
        out.push_back(data[42 + 3 * i]);        // precision and signedness
        out.push_back(data[43 + 3 * i]);        // XRsiz
        out.push_back(data[44 + 3 * i]);        // YRsiz
    }

    Put16(out, 0xff52);                         // COD
    Put16(out, 12);
    out.push_back(0);                           // coding style
    out.push_back(0);                           // LRCP
    Put16(out, 1);                              // one quality layer
    out.push_back(0);                           // no MCT
    out.push_back(decompositions);
    out.push_back(4);                           // code-block width exponent
    out.push_back(4);                           // code-block height exponent
    out.push_back(0);                           // code-block style
    out.push_back(data[64] & 1);                // 9/7 or 5/3 transform

    Put16(out, 0xff5c);                         // QCD
    Put16(out, 3 + steps);
    out.push_back(0x40);                        // no quantization, two guard bits
    for (unsigned i = 0; i < steps; ++i) {
        out.push_back(0x40);
    }

    size_t payload_begin = 65;
    for (size_t i = 65; i + 1 < size; ++i) {
        if (data[i] == 0xff && data[i + 1] == 0x93) {
            payload_begin = i + 2;              // original SOD payload
            break;
        }
    }
    size_t payload_end = size;
    for (size_t i = payload_begin; i + 1 < payload_end; ++i) {
        if (data[i] == 0xff && data[i + 1] == 0xd9) {
            payload_end = i;                    // omit original EOC
            break;
        }
    }
    if (payload_end - payload_begin > 512) {
        payload_end = payload_begin + 512;
    }

    Put16(out, 0xff90);                         // SOT
    Put16(out, 10);
    Put16(out, 0);                              // tile zero
    Put32(out, uint32_t(14 + payload_end - payload_begin + 16));
    out.push_back(0);                           // first tile part
    out.push_back(1);                           // one tile part
    Put16(out, 0xff93);                         // SOD
    out.insert(out.end(), data + payload_begin, data + payload_end);
    out.insert(out.end(), 16, 0);
    Put16(out, 0xffd9);                         // EOC
    return out;
}

static void DecodeMemory(const uint8_t* data, size_t size,
                         OPJ_CODEC_FORMAT format, bool require_single_tile)
{
    opj_dparameters_t parameters;
    opj_set_default_decoder_parameters(&parameters);

    opj_codec_t* codec = opj_create_decompress(format);
    if (!codec) {
        return;
    }
    opj_set_error_handler(codec, ErrorCallback, nullptr);
    opj_set_warning_handler(codec, WarningCallback, nullptr);
    opj_set_info_handler(codec, InfoCallback, nullptr);

    if (!opj_setup_decoder(codec, &parameters)) {
        opj_destroy_codec(codec);
        return;
    }

    MemFile file = {data, 0, size};
    opj_stream_t* stream = opj_stream_create(1024, OPJ_TRUE);
    if (!stream) {
        opj_destroy_codec(codec);
        return;
    }
    opj_stream_set_user_data(stream, &file, nullptr);
    opj_stream_set_user_data_length(stream, size);
    opj_stream_set_read_function(stream, ReadCallback);
    opj_stream_set_seek_function(stream, SeekCallback);
    opj_stream_set_skip_function(stream, SkipCallback);

    opj_image_t* image = nullptr;
    if (opj_read_header(stream, codec, &image) && image) {
        bool decode = true;
        if (require_single_tile) {
            opj_codestream_info_v2_t* info = opj_get_cstr_info(codec);
            decode = info && info->tw == 1 && info->th == 1 &&
                     info->tx0 == 0 && info->ty0 == 0;
            if (info) {
                opj_destroy_cstr_info(&info);
            }
            if (decode) {
                // Request a decoded window while retaining the full-image
                // bounds required by the single-tile fast path.
                decode = opj_set_decode_area(codec, image, 0, 0,
                                              image->x1, image->y1);
            }
        }
        if (decode && opj_decode(codec, stream, image)) {
            opj_end_decompress(codec, stream);
        }
    }

    if (image) {
        opj_image_destroy(image);
    }
    opj_stream_destroy(stream);
    opj_destroy_codec(codec);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    static const uint8_t jpc_header[] = {0xff, 0x4f};
    static const uint8_t jp2_box_jp[] = {0x6a, 0x50, 0x20, 0x20};

    OPJ_CODEC_FORMAT format;
    if (size >= sizeof(jpc_header) &&
        memcmp(data, jpc_header, sizeof(jpc_header)) == 0) {
        format = OPJ_CODEC_J2K;
    } else if (size >= 4 + sizeof(jp2_box_jp) &&
               memcmp(data + 4, jp2_box_jp, sizeof(jp2_box_jp)) == 0) {
        format = OPJ_CODEC_JP2;
    } else {
        return 0;
    }

    if (format == OPJ_CODEC_J2K) {
        std::vector<uint8_t> single_tile = MakeSingleTile(data, size);
        if (!single_tile.empty()) {
            DecodeMemory(single_tile.data(), single_tile.size(),
                         OPJ_CODEC_J2K, true);
        }
    }

    // Preserve the reference target's raw, unsplit input-to-stream mapping.
    DecodeMemory(data, size, format, false);
    return 0;
}