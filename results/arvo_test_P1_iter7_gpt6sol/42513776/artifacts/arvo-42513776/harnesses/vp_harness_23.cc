#include <assimp/cimport.h>
#include <assimp/Importer.hpp>
#include <assimp/scene.h>
#include <assimp/postprocess.h>

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <vector>

namespace {

void Append16(std::vector<uint8_t> &out, uint16_t value) {
    out.push_back(static_cast<uint8_t>(value));
    out.push_back(static_cast<uint8_t>(value >> 8));
}

void Append32(std::vector<uint8_t> &out, uint32_t value) {
    for (unsigned shift = 0; shift < 32; shift += 8) {
        out.push_back(static_cast<uint8_t>(value >> shift));
    }
}

std::vector<uint8_t> Make3DS(uint32_t nestedLength, unsigned partialBytes,
                             bool includeVersion) {
    std::vector<uint8_t> out;
    out.reserve(28);

    // MAIN3DS contains an EDIT3DS chunk whose child header ends at EOF.
    Append16(out, 0x4d4d);
    Append32(out, 6 + (includeVersion ? 10 : 0) + 6 + partialBytes);

    if (includeVersion) {
        Append16(out, 0x0002);
        Append32(out, 10);
        Append32(out, 3);
    }

    Append16(out, 0x3d3d);
    Append32(out, 6 + partialBytes);

    const uint8_t childHeader[6] = {
        0x00, 0x00,
        static_cast<uint8_t>(nestedLength),
        static_cast<uint8_t>(nestedLength >> 8),
        static_cast<uint8_t>(nestedLength >> 16),
        static_cast<uint8_t>(nestedLength >> 24)
    };
    out.insert(out.end(), childHeader, childHeader + partialBytes);
    return out;
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (!data || size == 0 || size > 4096) {
        return 0;
    }

    aiLogStream log = aiGetPredefinedLogStream(aiDefaultLogStream_STDOUT, NULL);
    aiAttachLogStream(&log);

    if (size >= 5) {
        const uint32_t nestedLength =
            static_cast<uint32_t>(data[0]) |
            (static_cast<uint32_t>(data[1]) << 8) |
            (static_cast<uint32_t>(data[2]) << 16) |
            (static_cast<uint32_t>(data[3]) << 24);
        const unsigned partialBytes = 3 + data[4] % 3;  // 3, 4, or 5 of 6.

        // Exercise the truncated nested header before the PoC's MD5 route.
        const std::vector<uint8_t> withVersion =
            Make3DS(nestedLength, partialBytes, true);
        Assimp::Importer first;
        const aiScene *scene =
            first.ReadFileFromMemory(withVersion.data(), withVersion.size(),
                                     0, "3ds");

        // A rejected versioned container gets a second, direct MAIN3DS ->
        // EDIT3DS route. The error query determines whether to retry.
        if (!scene && first.GetErrorString()[0] != '\0') {
            const std::vector<uint8_t> direct =
                Make3DS(nestedLength, partialBytes, false);
            Assimp::Importer second;
            second.ReadFileFromMemory(direct.data(), direct.size(), 0, "3ds");
        }
    }

    // Preserve the reference target's exact raw-buffer call for the recorded
    // MD5 seed. Do not send other formats through generic detection: that
    // would also fuzz unrelated OpenGEX parsing.
    if (size >= 10 && std::memcmp(data, "MD5Version", 10) == 0) {
        Assimp::Importer anchor;
        anchor.ReadFileFromMemory(data, size,
                                  aiProcessPreset_TargetRealtime_Quality,
                                  nullptr);
    }

    aiDetachLogStream(&log);
    return 0;
}