#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <limits.h>
#include "openjpeg.h"

#include <vector>

struct MemFile {
    const uint8_t* data;
    size_t position;
    size_t size;
};

static OPJ_SIZE_T ReadCallback(void* destination, OPJ_SIZE_T count,
                               void* user_data) {
    MemFile* file = static_cast<MemFile*>(user_data);
    if (file->position >= file->size || count == 0) {
        return static_cast<OPJ_SIZE_T>(-1);
    }

    size_t available = file->size - file->position;
    size_t take = count < available ? static_cast<size_t>(count) : available;
    memcpy(destination, file->data + file->position, take);
    file->position += take;
    return static_cast<OPJ_SIZE_T>(take);
}

static OPJ_BOOL SeekCallback(OPJ_OFF_T offset, void* user_data) {
    MemFile* file = static_cast<MemFile*>(user_data);
    if (offset < 0 || static_cast<uint64_t>(offset) > file->size) {
        return OPJ_FALSE;
    }
    file->position = static_cast<size_t>(offset);
    return OPJ_TRUE;
}

static OPJ_OFF_T SkipCallback(OPJ_OFF_T count, void* user_data) {
    MemFile* file = static_cast<MemFile*>(user_data);
    if (count >= 0) {
        size_t available = file->size - file->position;
        size_t take = static_cast<uint64_t>(count) < available
                          ? static_cast<size_t>(count) : available;
        file->position += take;
        return static_cast<OPJ_OFF_T>(take);
    }

    uint64_t magnitude = static_cast<uint64_t>(-(count + 1)) + 1;
    size_t take = magnitude < file->position
                      ? static_cast<size_t>(magnitude) : file->position;
    file->position -= take;
    return -static_cast<OPJ_OFF_T>(take);
}

static void MessageCallback(const char*, void*) {}

static void Append32(std::vector<uint8_t>& bytes, uint32_t value) {
    bytes.push_back(static_cast<uint8_t>(value >> 24));
    bytes.push_back(static_cast<uint8_t>(value >> 16));
    bytes.push_back(static_cast<uint8_t>(value >> 8));
    bytes.push_back(static_cast<uint8_t>(value));
}

/*
 * The primary route uses the input unchanged. For mutations that lose the
 * codestream markers, provide a second route with a complete J2K scaffold.
 * Its SIZ geometry, sampling, resolution count, transform and tile payload
 * still come directly from fuzz bytes.
 */
static std::vector<uint8_t> MakeCodestream(const uint8_t* data, size_t size) {
    std::vector<uint8_t> bytes;
    bytes.reserve(size + 256);

    const uint8_t soc_siz[] = {0xff, 0x4f, 0xff, 0x51, 0x00, 0x29,
                               0x00, 0x00};
    bytes.insert(bytes.end(), soc_siz, soc_siz + sizeof(soc_siz));

    // Eight four-byte SIZ image/tile coordinates, without narrowing them.
    bytes.insert(bytes.end(), data + 8, data + 40);

    const uint8_t component[] = {0x00, 0x01, data[42], data[43], data[44]};
    bytes.insert(bytes.end(), component, component + sizeof(component));

    const uint8_t cod[] = {
        0xff, 0x52, 0x00, 0x0c,
        0x00, 0x00, 0x00, 0x01, 0x00,
        data[60], 0x04, 0x04, 0x00, data[64]
    };
    bytes.insert(bytes.end(), cod, cod + sizeof(cod));

    // Supply the quantization entries needed by supported resolution counts.
    // Unsupported counts remain unchanged in COD for the decoder to reject.
    const unsigned levels = data[60];
    const unsigned bands = levels <= 32 ? 1 + 3 * levels : 1;
    const bool reversible = data[64] == 1;
    const unsigned entry_size = reversible ? 1 : 2;
    const unsigned qcd_length = 3 + bands * entry_size;
    bytes.push_back(0xff);
    bytes.push_back(0x5c);
    bytes.push_back(static_cast<uint8_t>(qcd_length >> 8));
    bytes.push_back(static_cast<uint8_t>(qcd_length));
    bytes.push_back(reversible ? 0x40 : 0x42);
    for (unsigned i = 0; i < bands; ++i) {
        bytes.push_back(0x40);
        if (!reversible) bytes.push_back(0x00);
    }

    const size_t payload_size = size - 65;
    const uint8_t sot[] = {0xff, 0x90, 0x00, 0x0a, 0x00, 0x00};
    bytes.insert(bytes.end(), sot, sot + sizeof(sot));
    Append32(bytes, static_cast<uint32_t>(14 + payload_size));
    bytes.push_back(0x00); // Tile-part index.
    bytes.push_back(0x01); // One tile part.
    bytes.push_back(0xff);
    bytes.push_back(0x93); // SOD.
    bytes.insert(bytes.end(), data + 65, data + size);
    bytes.push_back(0xff);
    bytes.push_back(0xd9); // EOC.
    return bytes;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 65 || size > (1U << 20)) return 0;

    std::vector<uint8_t> constructed;
    if (data[0] != 0xff || data[1] != 0x4f) {
        constructed = MakeCodestream(data, size);
        data = constructed.data();
        size = constructed.size();
    }

    MemFile file = {data, 0, size};
    opj_stream_t* stream = opj_stream_create(4096, OPJ_TRUE);
    if (!stream) return 0;

    opj_stream_set_user_data(stream, &file, nullptr);
    opj_stream_set_user_data_length(stream, size);
    opj_stream_set_read_function(stream, ReadCallback);
    opj_stream_set_seek_function(stream, SeekCallback);
    opj_stream_set_skip_function(stream, SkipCallback);

    opj_codec_t* codec = opj_create_decompress(OPJ_CODEC_J2K);
    if (!codec) {
        opj_stream_destroy(stream);
        return 0;
    }

    opj_set_error_handler(codec, MessageCallback, nullptr);
    opj_set_warning_handler(codec, MessageCallback, nullptr);
    opj_set_info_handler(codec, MessageCallback, nullptr);

    opj_dparameters_t parameters;
    opj_set_default_decoder_parameters(&parameters);

    opj_image_t* image = nullptr;
    if (opj_setup_decoder(codec, &parameters) &&
            opj_read_header(stream, codec, &image)) {
        // Deliberately use the explicit tile API, not opj_decode(): this
        // makes opj_j2k_decode_tile use private-image bounds.
        for (unsigned attempt = 0; attempt < 4; ++attempt) {
            OPJ_UINT32 tile_index = 0;
            OPJ_UINT32 tile_size = 0;
            OPJ_INT32 x0 = 0, y0 = 0, x1 = 0, y1 = 0;
            OPJ_UINT32 components = 0;
            OPJ_BOOL go_on = OPJ_FALSE;

            if (!opj_read_tile_header(codec, stream, &tile_index, &tile_size,
                                      &x0, &y0, &x1, &y1, &components,
                                      &go_on) || !go_on) {
                break;
            }

            if (tile_size > (4U << 20)) break;
            std::vector<uint8_t> tile(tile_size ? tile_size : 1);
            if (!opj_decode_tile_data(codec, tile_index, tile.data(),
                                      tile_size, stream)) {
                break;
            }
        }
    }

    if (image) opj_image_destroy(image);
    opj_destroy_codec(codec);
    opj_stream_destroy(stream);
    return 0;
}