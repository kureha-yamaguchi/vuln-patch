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

static OPJ_SIZE_T ReadCallback(void* buffer, OPJ_SIZE_T bytes, void* user)
{
    MemFile* file = static_cast<MemFile*>(user);
    if (file->nCurPos >= file->nLength) {
        return static_cast<OPJ_SIZE_T>(-1);
    }
    if (file->nCurPos + bytes >= file->nLength) {
        const size_t remaining = file->nLength - file->nCurPos;
        memcpy(buffer, file->pabyData + file->nCurPos, remaining);
        file->nCurPos = file->nLength;
        return remaining;
    }
    if (bytes == 0) {
        return static_cast<OPJ_SIZE_T>(-1);
    }
    memcpy(buffer, file->pabyData + file->nCurPos, bytes);
    file->nCurPos += bytes;
    return bytes;
}

static OPJ_BOOL SeekCallback(OPJ_OFF_T bytes, void* user)
{
    static_cast<MemFile*>(user)->nCurPos = bytes;
    return OPJ_TRUE;
}

static OPJ_OFF_T SkipCallback(OPJ_OFF_T bytes, void* user)
{
    static_cast<MemFile*>(user)->nCurPos += bytes;
    return bytes;
}

static void Decode(const uint8_t* data, size_t size, OPJ_CODEC_FORMAT format,
                   bool get_tile)
{
    MemFile file = {data, 0, size};
    opj_dparameters_t parameters;
    opj_set_default_decoder_parameters(&parameters);

    opj_codec_t* codec = opj_create_decompress(format);
    if (!codec) return;

    opj_set_error_handler(codec, ErrorCallback, nullptr);
    opj_set_warning_handler(codec, WarningCallback, nullptr);
    opj_set_info_handler(codec, InfoCallback, nullptr);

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
    if (opj_setup_decoder(codec, &parameters) &&
            opj_read_header(stream, codec, &image) && image) {
        if (get_tile) {
            opj_get_decoded_tile(codec, stream, image, 0);
        } else {
            opj_decode(codec, stream, image);
        }
    }

    if (image) opj_image_destroy(image);
    opj_stream_destroy(stream);
    opj_destroy_codec(codec);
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

/* Retain the seed's dimensions and component sampling, but make one tile
 * cover an image whose origin is zero. COD's resolution count and transform
 * are independently supplied by fuzz bytes. */
static std::vector<uint8_t> SingleTile(const uint8_t* data, size_t size)
{
    std::vector<uint8_t> out;
    if (size < 65) return out;

    const uint32_t width = Get32(data + 8);
    const uint32_t height = Get32(data + 12);
    const uint8_t levels = data[7];
    if (!width || !height || levels > 32 ||
            uint64_t(width) * height > 250000) {
        return out;
    }

    out.reserve(800);
    Put16(out, 0xff4f);                 // SOC
    Put16(out, 0xff51);                 // SIZ
    Put16(out, 47);                     // Three components
    Put16(out, 0);                      // Rsiz
    Put32(out, width);
    Put32(out, height);
    Put32(out, 0);                      // Image origin
    Put32(out, 0);
    Put32(out, width);                  // Exactly one tile
    Put32(out, height);
    Put32(out, 0);                      // Tile origin
    Put32(out, 0);
    Put16(out, 3);
    for (size_t i = 0; i < 3; ++i) {
        out.push_back(data[42 + 3 * i]); // Precision and sign
        out.push_back(data[43 + 3 * i]); // X sampling, without clamping
        out.push_back(data[44 + 3 * i]); // Y sampling, without clamping
    }

    Put16(out, 0xff52);                 // COD
    Put16(out, 12);
    out.push_back(0);                   // No precinct-size extension
    out.push_back(0);                   // LRCP
    Put16(out, 1);                      // One quality layer
    out.push_back(0);                   // No component transform
    out.push_back(levels);
    out.push_back(4);                   // Code-block dimensions
    out.push_back(4);
    out.push_back(0);                   // Code-block style
    out.push_back(data[50]);            // Reversible/irreversible selector

    Put16(out, 0xff5c);                 // QCD
    Put16(out, 4 + 3 * levels);
    out.push_back(0x40);                // No quantization, two guard bits
    for (unsigned i = 0; i < 1U + 3U * levels; ++i) {
        out.push_back(0x50);
    }

    size_t payload_begin = 65;
    for (size_t i = 65; i + 1 < size; ++i) {
        if (data[i] == 0xff && data[i + 1] == 0x93) {
            payload_begin = i + 2;     // Original SOD
            break;
        }
    }
    size_t payload_end = size;
    if (payload_end >= payload_begin + 2 &&
            data[payload_end - 2] == 0xff &&
            data[payload_end - 1] == 0xd9) {
        payload_end -= 2;
    }
    if (payload_end > payload_begin + 512) {
        payload_end = payload_begin + 512;
    }
    const size_t payload_size =
        payload_end > payload_begin ? payload_end - payload_begin : 0;

    Put16(out, 0xff90);                 // SOT
    Put16(out, 10);
    Put16(out, 0);                      // Tile zero
    Put32(out, static_cast<uint32_t>(14 + payload_size + 64));
    out.push_back(0);                   // Tile-part zero
    out.push_back(1);                   // One tile part
    Put16(out, 0xff93);                 // SOD
    if (payload_size) {
        out.insert(out.end(), data + payload_begin, data + payload_end);
    }
    out.insert(out.end(), 64, 0);       // Empty-packet padding
    Put16(out, 0xffd9);                 // EOC
    return out;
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
        const std::vector<uint8_t> single = SingleTile(data, size);
        if (!single.empty()) {
            // Exercise the one-tile NULL-output-buffer decode path first.
            Decode(single.data(), single.size(), OPJ_CODEC_J2K, false);
            // Independently exercise the public random-tile entry point.
            Decode(single.data(), single.size(), OPJ_CODEC_J2K, true);
        }
    }

    // Preserve the reference target's raw, unprefixed input-to-stream mapping.
    Decode(data, size, format, false);
    return 0;
}