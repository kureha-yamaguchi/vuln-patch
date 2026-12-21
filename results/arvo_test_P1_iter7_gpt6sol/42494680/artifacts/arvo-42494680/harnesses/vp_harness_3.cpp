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
#include <vector>
#include <unistd.h>

static void WriteAndReadCompressedPCD(const char* filename,
                                      const uint8_t* data, size_t size,
                                      unsigned width, unsigned count,
                                      unsigned field_size,
                                      uint32_t uncompressed_size) {
    // LZF literal runs make the compressed payload valid. The independently
    // supplied length word can still disagree with the records described by
    // WIDTH, COUNT, and SIZE.
    std::vector<uint8_t> compressed;
    compressed.reserve(uncompressed_size +
                       (uncompressed_size + 31) / 32);

    for (uint32_t pos = 0; pos < uncompressed_size;) {
        const uint32_t run =
            uncompressed_size - pos < 32 ? uncompressed_size - pos : 32;
        compressed.push_back(static_cast<uint8_t>(run - 1));
        for (uint32_t i = 0; i < run; ++i) {
            compressed.push_back(
                size > 4 ? data[4 + ((static_cast<size_t>(pos) + i) %
                                      (size - 4))]
                         : 0);
        }
        pos += run;
    }

    FILE* fp = fopen(filename, "wb");
    if (!fp)
        return;

    const int header_result = fprintf(
        fp,
        "# .PCD v0.7 - Point Cloud Data file format\n"
        "VERSION 0.7\n"
        "FIELDS f\n"
        "SIZE %u\n"
        "TYPE U\n"
        "COUNT %u\n"
        "WIDTH %u\n"
        "HEIGHT 1\n"
        "VIEWPOINT 0 0 0 1 0 0 0\n"
        "POINTS %u\n"
        "DATA binary_compressed\n",
        field_size, count, width, width);

    const uint32_t compressed_size =
        static_cast<uint32_t>(compressed.size());
    const uint8_t lengths[8] = {
        static_cast<uint8_t>(compressed_size),
        static_cast<uint8_t>(compressed_size >> 8),
        static_cast<uint8_t>(compressed_size >> 16),
        static_cast<uint8_t>(compressed_size >> 24),
        static_cast<uint8_t>(uncompressed_size),
        static_cast<uint8_t>(uncompressed_size >> 8),
        static_cast<uint8_t>(uncompressed_size >> 16),
        static_cast<uint8_t>(uncompressed_size >> 24)
    };

    const bool written =
        header_result >= 0 &&
        fwrite(lengths, 1, sizeof(lengths), fp) == sizeof(lengths) &&
        fwrite(compressed.data(), 1, compressed.size(), fp) ==
            compressed.size();
    const bool closed = fclose(fp) == 0;
    if (written && closed) {
        pcl::PCLPointCloud2 cloud;
        pcl::PCDReader reader;
        reader.read(filename, cloud);
    }
    unlink(filename);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 4 || size > (1u << 20))
        return 0;

    const unsigned width = data[0];
    const unsigned field_size = 1u << (data[1] % 3);
    const unsigned count = data[2];
    const uint32_t supplied_length = data[3];
    const uint32_t declared_record_bytes = width * count * field_size;

    char filename[256];
    snprintf(filename, sizeof(filename), "/tmp/libfuzzer.%d", getpid());

    // Test the independently supplied, potentially short decompressed
    // length first. A consistent-length file also exercises the compressed
    // body path if the inconsistent one is rejected.
    WriteAndReadCompressedPCD(filename, data, size, width, count,
                              field_size, supplied_length);
    if (declared_record_bytes != supplied_length) {
        WriteAndReadCompressedPCD(filename, data, size, width, count,
                                  field_size, declared_record_bytes);
    }

    // Preserve the reference target's exact raw-input-to-PLY mapping.
    FILE* fp = fopen(filename, "wb");
    if (!fp)
        return 0;
    const bool written = fwrite(data, size, 1, fp) == 1;
    const bool closed = fclose(fp) == 0;
    if (written && closed) {
        pcl::PCLPointCloud2 cloud_blob;
        pcl::PLYReader reader;
        reader.read(filename, cloud_blob);
    }
    unlink(filename);
    return 0;
}