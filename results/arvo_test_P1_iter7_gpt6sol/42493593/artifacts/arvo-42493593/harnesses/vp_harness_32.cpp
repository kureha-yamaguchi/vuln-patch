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

static void MessageCallback(const char*, void*) {}

static OPJ_SIZE_T ReadCallback(void* buffer, OPJ_SIZE_T bytes, void* user)
{
    MemFile* file = static_cast<MemFile*>(user);
    if (file->nCurPos >= file->nLength) {
        return static_cast<OPJ_SIZE_T>(-1);
    }
    if (bytes >= file->nLength - file->nCurPos) {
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
    MemFile* file = static_cast<MemFile*>(user);
    file->nCurPos = bytes;
    return OPJ_TRUE;
}

static OPJ_OFF_T SkipCallback(OPJ_OFF_T bytes, void* user)
{
    MemFile* file = static_cast<MemFile*>(user);
    file->nCurPos += bytes;
    return bytes;
}

static void Decode(const uint8_t* data, size_t size,
                   OPJ_CODEC_FORMAT format, bool single_tile_variant)
{
    MemFile file = {data, 0, size};
    opj_stream_t* stream = opj_stream_create(1024, OPJ_TRUE);
    if (!stream) {
        return;
    }

    opj_stream_set_user_data(stream, &file, NULL);
    opj_stream_set_user_data_length(stream, size);
    opj_stream_set_read_function(stream, ReadCallback);
    opj_stream_set_seek_function(stream, SeekCallback);
    opj_stream_set_skip_function(stream, SkipCallback);

    opj_codec_t* codec = opj_create_decompress(format);
    if (!codec) {
        opj_stream_destroy(stream);
        return;
    }

    opj_set_error_handler(codec, MessageCallback, NULL);
    opj_set_warning_handler(codec, MessageCallback, NULL);
    opj_set_info_handler(codec, MessageCallback, NULL);

    opj_dparameters_t parameters;
    opj_set_default_decoder_parameters(&parameters);
    opj_image_t* image = NULL;

    if (opj_setup_decoder(codec, &parameters)) {
        // Exercise a configured decoder on the constructed single-tile path.
        if (single_tile_variant) {
            opj_codec_set_threads(codec, 1);
        }
        if (opj_read_header(stream, codec, &image) && image) {
            if (opj_decode(codec, stream, image)) {
                opj_end_decompress(codec, stream);
            }
        }
    }

    if (image) {
        opj_image_destroy(image);
    }
    opj_destroy_codec(codec);
    opj_stream_destroy(stream);
}

static uint16_t Get16(const uint8_t* p)
{
    return static_cast<uint16_t>((static_cast<unsigned>(p[0]) << 8) | p[1]);
}

static uint32_t Get32(const uint8_t* p)
{
    return (static_cast<uint32_t>(p[0]) << 24) |
           (static_cast<uint32_t>(p[1]) << 16) |
           (static_cast<uint32_t>(p[2]) << 8) | p[3];
}

static void Put16(std::vector<uint8_t>& out, uint16_t value)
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

static void Marker(std::vector<uint8_t>& out, uint8_t second)
{
    out.push_back(0xff);
    out.push_back(second);
}

static std::vector<uint8_t> MakeSingleTile(const uint8_t* data, size_t size)
{
    std::vector<uint8_t> out;
    if (size < 51 || data[0] != 0xff || data[1] != 0x4f ||
            data[2] != 0xff || data[3] != 0x51) {
        return out;
    }

    // These are the original SIZ fields, not a consumed fuzz-input prefix.
    // Reject impractically large allocations rather than narrowing the
    // geometry values passed to the decoder.
    const uint32_t width = Get32(data + 8);
    const uint32_t height = Get32(data + 12);
    const uint16_t components = Get16(data + 40);
    if (!width || !height || width > INT_MAX || height > INT_MAX ||
            static_cast<uint64_t>(width) * height > 1048576 ||
            components == 0 || components > 4 ||
            size < 42u + 3u * components) {
        return out;
    }

    out.reserve(size + 128);
    Marker(out, 0x4f);                 // SOC
    Marker(out, 0x51);                 // SIZ
    Put16(out, static_cast<uint16_t>(38 + 3 * components));
    Put16(out, 2);                    // Rsiz
    Put32(out, width);                // Xsiz
    Put32(out, height);               // Ysiz
    Put32(out, 0);                    // XOsiz
    Put32(out, 0);                    // YOsiz
    Put32(out, width);                // XTsiz: exactly one tile
    Put32(out, height);               // YTsiz: exactly one tile
    Put32(out, 0);                    // XTOsiz
    Put32(out, 0);                    // YTOsiz
    Put16(out, components);
    out.insert(out.end(), data + 42, data + 42 + 3 * components);

    // Retain the seed's fuzz-controlled COD/QCD parameters when their marker
    // segments are present. In particular, this preserves its resolution
    // count, transform choice, and quantization without altering the raw
    // codestream subsequently given to the anchored decode.
    size_t cod = size, qcd = size, cod_size = 0, qcd_size = 0;
    size_t sot = size;
    const size_t siz_end = 4u + Get16(data + 4);
    if (siz_end <= size) {
        for (size_t p = siz_end; p + 4 <= size;) {
            if (data[p] != 0xff) {
                break;
            }
            if (data[p + 1] == 0x90) {
                sot = p;
                break;
            }
            const size_t segment = Get16(data + p + 2);
            if (segment < 2 || segment > size - p - 2) {
                break;
            }
            if (data[p + 1] == 0x52) {
                cod = p;
                cod_size = segment + 2;
            } else if (data[p + 1] == 0x5c) {
                qcd = p;
                qcd_size = segment + 2;
            }
            p += segment + 2;
        }
    }

    if (cod != size) {
        out.insert(out.end(), data + cod, data + cod + cod_size);
    } else {
        const uint8_t levels = size > 60 ? data[60] : 1;
        const uint8_t transform = size > 64 ? data[64] : 1;
        Marker(out, 0x52);
        Put16(out, 12);
        out.push_back(0);             // Scod
        out.push_back(0);             // LRCP
        Put16(out, 1);                // One quality layer
        out.push_back(0);             // No MCT
        out.push_back(levels);
        out.push_back(4);
        out.push_back(4);
        out.push_back(0);
        out.push_back(transform);
    }

    if (qcd != size) {
        out.insert(out.end(), data + qcd, data + qcd + qcd_size);
    } else {
        const unsigned levels = size > 60 ? data[60] : 1;
        Marker(out, 0x5c);
        Put16(out, static_cast<uint16_t>(4 + 3 * levels));
        out.push_back(0x40);         // Reversible, no quantization
        for (unsigned i = 0; i < 1 + 3 * levels; ++i) {
            out.push_back(0x40);
        }
    }

    size_t payload_begin = size, payload_end = size;
    if (sot != size) {
        for (size_t p = sot + 2; p + 1 < size; ++p) {
            if (data[p] == 0xff && data[p + 1] == 0x93) {
                payload_begin = p + 2;
                payload_end = size;
                if (payload_end >= 2 && data[payload_end - 2] == 0xff &&
                        data[payload_end - 1] == 0xd9) {
                    payload_end -= 2;
                }
                break;
            }
        }
    }
    if (payload_begin == size) {
        payload_begin = size > 16 ? size - 16 : size;
        payload_end = size;
    }
    const size_t payload_size = payload_end - payload_begin;
    if (payload_size > 65536) {
        return std::vector<uint8_t>();
    }

    Marker(out, 0x90);                // SOT
    Put16(out, 10);
    Put16(out, 0);                    // The sole tile
    Put32(out, static_cast<uint32_t>(14 + payload_size));
    out.push_back(0);                 // First tile-part
    out.push_back(1);                 // One tile-part
    Marker(out, 0x93);                // SOD
    out.insert(out.end(), data + payload_begin, data + payload_end);
    Marker(out, 0xd9);                // EOC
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

    // Do the distinct, single-tile decode first: the vulnerable raw decode
    // may crash before any calls placed after it could execute.
    if (format == OPJ_CODEC_J2K) {
        std::vector<uint8_t> single_tile = MakeSingleTile(data, size);
        if (!single_tile.empty()) {
            Decode(single_tile.data(), single_tile.size(), OPJ_CODEC_J2K, true);
        }
    }

    // Anchor: pass the complete original input, with no prefix consumption,
    // rewriting, reduction, or decode-area change.
    Decode(data, size, format, false);
    return 0;
}