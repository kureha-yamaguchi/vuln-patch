#include <pcl/io/ply_io.h>
#include <pcl/conversions.h>
#include <pcl/PolygonMesh.h>
#include <pcl/PCLPointCloud2.h>
#include <pcl/point_cloud.h>
#include <pcl/point_types.h>

#include <pcl/io/pcd_io.h>

#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <unistd.h>

namespace {

bool writeLength(FILE* fp, uint32_t value) {
    for (unsigned i = 0; i < 4; ++i) {
        if (std::fputc(static_cast<unsigned char>(value >> (8 * i)), fp) == EOF)
            return false;
    }
    return true;
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 5 || size > 65536)
        return 0;

    const unsigned width = data[0];
    const unsigned height = 1u + (data[1] & 3u);
    const unsigned points = (data[4] & 0x10u) ? data[2] : width * height;
    const unsigned count = data[3];
    const unsigned field_size = 1u << (data[4] & 3u);
    const bool second_field = (data[4] & 0x08u) != 0;

    size_t payload_offset = 5;
    uint32_t advertised_uncompressed_size = 0;
    uint32_t advertised_compressed_size = 0;

    if ((data[4] & 0x80u) && size >= 9) {
        advertised_uncompressed_size =
            static_cast<uint32_t>(data[5]) |
            (static_cast<uint32_t>(data[6]) << 8);
        advertised_compressed_size =
            static_cast<uint32_t>(data[7]) |
            (static_cast<uint32_t>(data[8]) << 8);
        payload_offset = 9;
    }

    const size_t payload_size = size - payload_offset;
    const uint32_t encoded_size =
        static_cast<uint32_t>(payload_size + (payload_size + 31) / 32);

    if (!(data[4] & 0x80u) || size < 9) {
        advertised_uncompressed_size = static_cast<uint32_t>(payload_size);
        advertised_compressed_size = encoded_size;
    }

    char filename[256];
    std::snprintf(filename, sizeof(filename), "/tmp/libfuzzer.pcd.%d",
                  static_cast<int>(getpid()));

    FILE* fp = std::fopen(filename, "wb");
    if (!fp)
        return 0;

    int header_result;
    if (second_field) {
        header_result = std::fprintf(
            fp,
            "# .PCD v0.7 - Point Cloud Data file format\n"
            "VERSION .7\n"
            "FIELDS x y\n"
            "SIZE %u %u\n"
            "TYPE U U\n"
            "COUNT %u 1\n"
            "WIDTH %u\n"
            "HEIGHT %u\n"
            "POINTS %u\n"
            "DATA binary_compressed\n",
            field_size, 1u << (data[2] & 3u), count,
            width, height, points);
    } else {
        header_result = std::fprintf(
            fp,
            "# .PCD v0.7 - Point Cloud Data file format\n"
            "VERSION .7\n"
            "FIELDS x\n"
            "SIZE %u\n"
            "TYPE U\n"
            "COUNT %u\n"
            "WIDTH %u\n"
            "HEIGHT %u\n"
            "POINTS %u\n"
            "DATA binary_compressed\n",
            field_size, count, width, height, points);
    }

    bool written = header_result >= 0 &&
                   writeLength(fp, advertised_compressed_size) &&
                   writeLength(fp, advertised_uncompressed_size);

    // Encode the fuzz-controlled body as LZF literal runs. This makes the
    // compressed-data reader process the body rather than falling through to
    // the uncompressed PCD format.
    for (size_t pos = 0; written && pos < payload_size;) {
        const size_t run = (payload_size - pos < 32) ? payload_size - pos : 32;
        written = std::fputc(static_cast<int>(run - 1), fp) != EOF &&
                  std::fwrite(data + payload_offset + pos, 1, run, fp) == run;
        pos += run;
    }

    if (std::fclose(fp) != 0)
        written = false;

    if (written) {
        pcl::PCLPointCloud2 cloud;
        pcl::PCDReader reader;
        reader.read(filename, cloud);
    }

    unlink(filename);
    return 0;
}