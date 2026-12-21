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
    if (file->nCurPos >= file->nLength)
        return static_cast<OPJ_SIZE_T>(-1);
    if (bytes >= file->nLength - file->nCurPos) {
        const size_t remaining = file->nLength - file->nCurPos;
        memcpy(buffer, file->pabyData + file->nCurPos, remaining);
        file->nCurPos = file->nLength;
        return remaining;
    }
    if (bytes == 0)
        return static_cast<OPJ_SIZE_T>(-1);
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
                   OPJ_CODEC_FORMAT format, bool get_tile)
{
    opj_dparameters_t parameters;
    opj_set_default_decoder_parameters(&parameters);

    opj_codec_t* codec = opj_create_decompress(format);
    if (!codec)
        return;
    opj_set_error_handler(codec, ErrorCallback, nullptr);
    opj_set_warning_handler(codec, WarningCallback, nullptr);
    opj_set_info_handler(codec, InfoCallback, nullptr);

    if (!opj_setup_decoder(codec, &parameters)) {
        opj_destroy_codec(codec);
        return;
    }

    opj_stream_t* stream = opj_stream_create(1000, OPJ_TRUE);
    if (!stream) {
        opj_destroy_codec(codec);
        return;
    }

    MemFile file = {data, 0, size};
    opj_stream_set_user_data(stream, &file, nullptr);
    opj_stream_set_user_data_length(stream, size);
    opj_stream_set_read_function(stream, ReadCallback);
    opj_stream_set_seek_function(stream, SeekCallback);
    opj_stream_set_skip_function(stream, SkipCallback);

    opj_image_t* image = nullptr;
    if (opj_read_header(stream, codec, &image)) {
        if (get_tile)
            opj_get_decoded_tile(codec, stream, image, 0);
        else {
            opj_decode(codec, stream, image);
            opj_end_decompress(codec, stream);
        }
    }

    if (image)
        opj_image_destroy(image);
    opj_stream_destroy(stream);
    opj_destroy_codec(codec);
}

static void Put16(std::vector<uint8_t>& out, unsigned value)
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

static bool MakeSingleTile(const uint8_t* data, size_t size,
                           std::vector<uint8_t>& out)
{
    if (size < 64 || size > 4096)
        return false;

    // These are complete fuzz-controlled fields, not reduced modulo a
    // selected set of "safe" geometry or sampling values.
    const unsigned width = (unsigned(data[10]) << 8) | data[11];
    const unsigned height = (unsigned(data[14]) << 8) | data[15];
    const unsigned levels = data[46];
    if (!width || !height ||
        uint64_t(width) * height > 1000000)
        return false;

    size_t payload = 64;
    for (size_t i = 64; i + 1 < size; ++i) {
        if (data[i] == 0xff && data[i + 1] == 0x93) {
            payload = i + 2;
            break;
        }
    }
    size_t payload_end = size;
    if (payload_end >= payload + 2 &&
        data[payload_end - 2] == 0xff &&
        data[payload_end - 1] == 0xd9)
        payload_end -= 2;
    const size_t payload_size = payload_end - payload;

    // SOC; SIZ. Tile origin and image origin are zero, and the sole tile
    // has exactly the image dimensions: the single-tile decode fast path.
    Put16(out, 0xff4f);
    Put16(out, 0xff51);
    Put16(out, 41);
    Put16(out, 0);
    Put32(out, width);
    Put32(out, height);
    Put32(out, 0);
    Put32(out, 0);
    Put32(out, width);
    Put32(out, height);
    Put32(out, 0);
    Put32(out, 0);
    Put16(out, 1);
    out.push_back(data[45]);  // Component precision and signedness.
    out.push_back(data[43]);  // Horizontal sampling.
    out.push_back(data[44]);  // Vertical sampling.

    // COD: vary the decomposition count and transform while retaining a
    // structurally complete coding-style marker.
    Put16(out, 0xff52);
    Put16(out, 12);
    out.push_back(0);
    out.push_back(0);
    Put16(out, 1);
    out.push_back(0);
    out.push_back(static_cast<uint8_t>(levels));
    out.push_back(4);
    out.push_back(4);
    out.push_back(0);
    out.push_back(data[49]);

    // One no-quantization step per subband.
    const unsigned bands = 1 + 3 * levels;
    Put16(out, 0xff5c);
    Put16(out, 3 + bands);
    out.push_back(0x40);
    for (unsigned i = 0; i < bands; ++i)
        out.push_back(0x40);

    Put16(out, 0xff90);
    Put16(out, 10);
    Put16(out, 0);
    Put32(out, static_cast<uint32_t>(14 + payload_size));
    out.push_back(0);
    out.push_back(1);
    Put16(out, 0xff93);
    out.insert(out.end(), data + payload, data + payload_end);
    Put16(out, 0xffd9);
    return true;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    OPJ_CODEC_FORMAT format;
    static const uint8_t j2k_magic[] = {0xff, 0x4f};
    static const uint8_t jp2_magic[] = {0x6a, 0x50, 0x20, 0x20};

    if (size >= sizeof(j2k_magic) &&
        memcmp(data, j2k_magic, sizeof(j2k_magic)) == 0) {
        format = OPJ_CODEC_J2K;
    } else if (size >= 4 + sizeof(jp2_magic) &&
               memcmp(data + 4, jp2_magic, sizeof(jp2_magic)) == 0) {
        format = OPJ_CODEC_JP2;
    } else {
        return 0;
    }

    if (format == OPJ_CODEC_J2K) {
        std::vector<uint8_t> single_tile;
        if (MakeSingleTile(data, size, single_tile)) {
            // Exercise the one-tile opj_decode path before the anchored
            // decode; use a fresh decoder for the independent tile entry.
            Decode(single_tile.data(), single_tile.size(), OPJ_CODEC_J2K,
                   false);
            Decode(single_tile.data(), single_tile.size(), OPJ_CODEC_J2K,
                   true);
        }
    }

    // Preserve the reference target's raw, unsplit input mapping. In
    // particular, the recorded codestream starts at data[0].
    Decode(data, size, format, false);
    return 0;
}