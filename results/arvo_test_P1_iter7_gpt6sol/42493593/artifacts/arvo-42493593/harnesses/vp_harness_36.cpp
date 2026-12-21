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
        size_t available = file->nLength - file->nCurPos;
        memcpy(buffer, file->pabyData + file->nCurPos, available);
        file->nCurPos = file->nLength;
        return available;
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

extern "C" int LLVMFuzzerInitialize(int*, char***)
{
    return 0;
}

/* Each call owns a fresh decoder and stream; neither decoder is reused after
 * its tile data or image storage has been transferred. */
static void Decode(const uint8_t* data, size_t size,
                   OPJ_CODEC_FORMAT format, bool random_tile)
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
    opj_stream_t* stream = opj_stream_default_create(OPJ_TRUE);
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
    if (opj_read_header(stream, codec, &image)) {
        if (random_tile) {
            /* A separate public entry path into tile decoding, on the same
             * synthesized single-tile codestream. */
            opj_get_decoded_tile(codec, stream, image, 0);
        } else if (opj_decode(codec, stream, image)) {
            opj_end_decompress(codec, stream);
        }
    }

    if (image) {
        opj_image_destroy(image);
    }
    opj_stream_destroy(stream);
    opj_destroy_codec(codec);
}

static uint16_t BE16(const uint8_t* p)
{
    return static_cast<uint16_t>((static_cast<unsigned>(p[0]) << 8) | p[1]);
}

static uint32_t BE32(const uint8_t* p)
{
    return (static_cast<uint32_t>(p[0]) << 24) |
           (static_cast<uint32_t>(p[1]) << 16) |
           (static_cast<uint32_t>(p[2]) << 8) | p[3];
}

static void Put32(std::vector<uint8_t>& out, size_t pos, uint32_t value)
{
    out[pos] = static_cast<uint8_t>(value >> 24);
    out[pos + 1] = static_cast<uint8_t>(value >> 16);
    out[pos + 2] = static_cast<uint8_t>(value >> 8);
    out[pos + 3] = static_cast<uint8_t>(value);
}

/* Preserve the input's SIZ component descriptions, COD, QCD and tile bytes.
 * Only the SIZ image/tile origins and tile extent are changed to select the
 * whole-image, one-tile path. No input geometry or sampling value is clamped. */
static bool MakeSingleTile(const uint8_t* data, size_t size,
                           std::vector<uint8_t>& out)
{
    if (size < 51 || size > 8192 || data[0] != 0xff ||
        data[1] != 0x4f || data[2] != 0xff || data[3] != 0x51) {
        return false;
    }

    const size_t siz_length = BE16(data + 4);
    const uint16_t components = BE16(data + 40);
    const size_t siz_end = 4 + siz_length;
    if (siz_length != 38u + 3u * components || siz_end > size) {
        return false;
    }

    const uint32_t width = BE32(data + 8);
    const uint32_t height = BE32(data + 12);
    if (!width || !height ||
        static_cast<uint64_t>(width) * height > (1u << 21)) {
        return false;
    }

    size_t cod = size, cod_end = size;
    size_t qcd = size, qcd_end = size;
    size_t sot = size;
    for (size_t pos = siz_end; pos + 4 <= size;) {
        if (data[pos] != 0xff) {
            return false;
        }
        const uint16_t marker = BE16(data + pos);
        if (marker == 0xff90) {
            sot = pos;
            break;
        }
        const size_t segment_length = BE16(data + pos + 2);
        if (segment_length < 2 || segment_length > size - pos - 2) {
            return false;
        }
        if (marker == 0xff52) {
            cod = pos;
            cod_end = pos + 2 + segment_length;
        } else if (marker == 0xff5c) {
            qcd = pos;
            qcd_end = pos + 2 + segment_length;
        }
        pos += 2 + segment_length;
    }
    if (cod == size || qcd == size || sot > size ||
        size - sot < 14 || BE16(data + sot + 2) != 10 ||
        data[sot + 12] != 0xff || data[sot + 13] != 0x93) {
        return false;
    }

    const size_t payload_start = sot + 14;
    const size_t payload_end =
        size >= payload_start + 2 &&
        data[size - 2] == 0xff && data[size - 1] == 0xd9
            ? size - 2 : size;
    if (payload_end < payload_start) {
        return false;
    }

    out.assign(data, data + siz_end);
    /* SIZ: XOsiz, YOsiz, XTsiz, YTsiz, XTOsiz, YTOsiz. */
    for (size_t pos = 16; pos < 40; ++pos) {
        out[pos] = 0;
    }
    Put32(out, 24, width);
    Put32(out, 28, height);

    out.insert(out.end(), data + cod, data + cod_end);
    out.insert(out.end(), data + qcd, data + qcd_end);

    const size_t tile_part_size = 14 + payload_end - payload_start;
    const size_t new_sot = out.size();
    const uint8_t tile_header[] = {
        0xff, 0x90, 0x00, 0x0a, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
        0xff, 0x93
    };
    out.insert(out.end(), tile_header, tile_header + sizeof(tile_header));
    Put32(out, new_sot + 6, static_cast<uint32_t>(tile_part_size));
    out.insert(out.end(), data + payload_start, data + payload_end);
    out.push_back(0xff);
    out.push_back(0xd9);
    return true;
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
        std::vector<uint8_t> single_tile;
        if (MakeSingleTile(data, size, single_tile)) {
            /* Take the one-tile fast path before the unchanged PoC decode.
             * Then exercise the distinct tile-selection entry point using a
             * fresh decoder, not the state consumed by opj_decode. */
            Decode(single_tile.data(), single_tile.size(), OPJ_CODEC_J2K,
                   false);
            Decode(single_tile.data(), single_tile.size(), OPJ_CODEC_J2K,
                   true);
        }
    }

    /* Anchor: the complete original byte sequence, with no prefix consumed
     * or re-encoding, enters the ordinary decoder and memory stream. */
    Decode(data, size, format, false);
    return 0;
}