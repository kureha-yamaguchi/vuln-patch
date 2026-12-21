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

static OPJ_SIZE_T ReadCallback(void *pBuffer, OPJ_SIZE_T nBytes,
                               void *pUserData) {
    MemFile *memFile = static_cast<MemFile *>(pUserData);
    if (memFile->nCurPos >= memFile->nLength)
        return static_cast<OPJ_SIZE_T>(-1);
    if (memFile->nCurPos + nBytes >= memFile->nLength) {
        size_t nToRead = memFile->nLength - memFile->nCurPos;
        memcpy(pBuffer, memFile->pabyData + memFile->nCurPos, nToRead);
        memFile->nCurPos = memFile->nLength;
        return nToRead;
    }
    if (nBytes == 0)
        return static_cast<OPJ_SIZE_T>(-1);
    memcpy(pBuffer, memFile->pabyData + memFile->nCurPos, nBytes);
    memFile->nCurPos += nBytes;
    return nBytes;
}

/* Keep the reference target's seek/skip behavior for the unmodified input. */
static OPJ_BOOL SeekCallback(OPJ_OFF_T nBytes, void *pUserData) {
    MemFile *memFile = static_cast<MemFile *>(pUserData);
    memFile->nCurPos = nBytes;
    return OPJ_TRUE;
}

static OPJ_OFF_T SkipCallback(OPJ_OFF_T nBytes, void *pUserData) {
    MemFile *memFile = static_cast<MemFile *>(pUserData);
    memFile->nCurPos += nBytes;
    return nBytes;
}

/* The constructed stream can contain arbitrary mutated tile data. */
static OPJ_BOOL BoundedSeek(OPJ_OFF_T offset, void *pUserData) {
    MemFile *memFile = static_cast<MemFile *>(pUserData);
    if (offset < 0 || static_cast<uint64_t>(offset) > memFile->nLength)
        return OPJ_FALSE;
    memFile->nCurPos = static_cast<size_t>(offset);
    return OPJ_TRUE;
}

static OPJ_OFF_T BoundedSkip(OPJ_OFF_T count, void *pUserData) {
    MemFile *memFile = static_cast<MemFile *>(pUserData);
    if (count < 0) {
        if (static_cast<uint64_t>(-(count + 1)) + 1 > memFile->nCurPos)
            return -1;
        memFile->nCurPos -= static_cast<size_t>(-count);
    } else {
        if (static_cast<uint64_t>(count) >
            memFile->nLength - memFile->nCurPos)
            return -1;
        memFile->nCurPos += static_cast<size_t>(count);
    }
    return count;
}

static void Decode(const uint8_t *data, size_t size,
                   OPJ_CODEC_FORMAT format, bool constructed) {
    opj_dparameters_t parameters;
    opj_set_default_decoder_parameters(&parameters);

    opj_codec_t *codec = opj_create_decompress(format);
    if (!codec)
        return;

    opj_set_error_handler(codec, ErrorCallback, nullptr);
    opj_set_warning_handler(codec, WarningCallback, nullptr);
    opj_set_info_handler(codec, InfoCallback, nullptr);

    if (!opj_setup_decoder(codec, &parameters)) {
        opj_destroy_codec(codec);
        return;
    }

    MemFile file = {data, 0, size};
    opj_stream_t *stream = opj_stream_create(1024, OPJ_TRUE);
    if (!stream) {
        opj_destroy_codec(codec);
        return;
    }

    opj_stream_set_user_data(stream, &file, nullptr);
    opj_stream_set_user_data_length(stream, size);
    opj_stream_set_read_function(stream, ReadCallback);
    opj_stream_set_seek_function(stream,
                                 constructed ? BoundedSeek : SeekCallback);
    opj_stream_set_skip_function(stream,
                                 constructed ? BoundedSkip : SkipCallback);

    opj_image_t *image = nullptr;
    if (opj_read_header(stream, codec, &image) && image) {
        if (opj_decode(codec, stream, image))
            opj_end_decompress(codec, stream);
    }

    if (image)
        opj_image_destroy(image);
    opj_stream_destroy(stream);
    opj_destroy_codec(codec);
}

static uint32_t BE32(const uint8_t *p) {
    return (uint32_t(p[0]) << 24) | (uint32_t(p[1]) << 16) |
           (uint32_t(p[2]) << 8) | uint32_t(p[3]);
}

static void Put16(std::vector<uint8_t> &out, uint32_t value) {
    out.push_back(static_cast<uint8_t>(value >> 8));
    out.push_back(static_cast<uint8_t>(value));
}

static void Put32(std::vector<uint8_t> &out, uint32_t value) {
    out.push_back(static_cast<uint8_t>(value >> 24));
    out.push_back(static_cast<uint8_t>(value >> 16));
    out.push_back(static_cast<uint8_t>(value >> 8));
    out.push_back(static_cast<uint8_t>(value));
}

static void ConstructSingleTile(const uint8_t *data, size_t size,
                                std::vector<uint8_t> &out) {
    /* Read SIZ's dimensions and component sampling without narrowing them.
       Only resource-excessive cases skip this additional decode; the original
       input is decoded independently below. */
    if (size < 62 || size > 16384 ||
        data[0] != 0xff || data[1] != 0x4f ||
        data[2] != 0xff || data[3] != 0x51)
        return;

    const uint32_t width = BE32(data + 8);
    const uint32_t height = BE32(data + 12);
    const uint32_t components = (uint32_t(data[40]) << 8) | data[41];
    if (!width || !height || components == 0 || components > 4 ||
        uint64_t(width) * height * components > 262144 ||
        size < 42 + 3 * components)
        return;

    for (uint32_t i = 0; i < components; ++i) {
        if (!data[43 + 3 * i] || !data[44 + 3 * i])
            return;
    }

    /* Locate the original tile payload. Its bytes are spliced into the new
       tile part without changing the raw input passed to the anchor decode. */
    size_t payloadAt = size;
    size_t at = 2;
    while (at + 4 <= size && data[at] == 0xff) {
        if (data[at + 1] == 0x90) {
            size_t tileAt = at + 12;
            if (tileAt + 2 <= size &&
                data[tileAt] == 0xff && data[tileAt + 1] == 0x93)
                payloadAt = tileAt + 2;
            break;
        }
        const size_t length = (size_t(data[at + 2]) << 8) | data[at + 3];
        if (length < 2 || length > size - at - 2)
            break;
        at += 2 + length;
    }

    size_t payloadLength = 0;
    if (payloadAt < size) {
        payloadLength = size - payloadAt;
        if (payloadLength >= 2 &&
            data[size - 2] == 0xff && data[size - 1] == 0xd9)
            payloadLength -= 2;
    }

    /* SOC; SIZ: image and its sole tile share the origin and dimensions.
       Thus opj_decode can select opj_j2k_decode_tiles' single-tile path. */
    Put16(out, 0xff4f);
    Put16(out, 0xff51);
    Put16(out, 38 + 3 * components);
    Put16(out, 0);
    Put32(out, width);
    Put32(out, height);
    Put32(out, 0);
    Put32(out, 0);
    Put32(out, width);
    Put32(out, height);
    Put32(out, 0);
    Put32(out, 0);
    Put16(out, components);
    for (uint32_t i = 0; i < components; ++i) {
        out.push_back(data[42 + 3 * i]);
        out.push_back(data[43 + 3 * i]);
        out.push_back(data[44 + 3 * i]);
    }

    /* COD: the decomposition count is an unmodified fuzz byte. */
    Put16(out, 0xff52);
    Put16(out, 12);
    out.push_back(0);          // Coding style
    out.push_back(0);          // Progression order
    Put16(out, 1);             // One quality layer
    out.push_back(0);          // No multi-component transform
    out.push_back(data[61]);   // Number of decomposition levels
    out.push_back(4);
    out.push_back(4);
    out.push_back(0);
    out.push_back(1);          // Reversible inverse DWT

    Put16(out, 0xff5c);        // QCD
    Put16(out, 4);
    out.push_back(0x40);
    out.push_back(0x40);

    Put16(out, 0xff90);        // SOT
    Put16(out, 10);
    Put16(out, 0);
    Put32(out, static_cast<uint32_t>(14 + payloadLength));
    out.push_back(0);
    out.push_back(1);
    Put16(out, 0xff93);        // SOD
    if (payloadLength)
        out.insert(out.end(), data + payloadAt,
                   data + payloadAt + payloadLength);
    Put16(out, 0xffd9);        // EOC
}

extern "C" int LLVMFuzzerInitialize(int *, char ***) {
    return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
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
        std::vector<uint8_t> singleTile;
        ConstructSingleTile(data, size, singleTile);
        if (!singleTile.empty())
            Decode(singleTile.data(), singleTile.size(), OPJ_CODEC_J2K, true);
    }

    /* Anchor: the complete, unchanged PoC bytes enter the same in-memory
       stream and default decoder path as the reference target. */
    Decode(data, size, format, false);
    return 0;
}