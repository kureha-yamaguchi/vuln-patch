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

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 12 || size > 65536)
        return 0;

    // Encode the fuzz-controlled body as LZF literal runs so that ordinary
    // inputs can reach PCD's binary-compressed record reconstruction.
    std::vector<uint8_t> compressed;
    compressed.reserve(size + size / 32 + 1);
    for (size_t pos = 12; pos < size;) {
        const size_t run = (size - pos < 32) ? size - pos : 32;
        compressed.push_back(static_cast<uint8_t>(run - 1));
        compressed.insert(compressed.end(), data + pos, data + pos + run);
        pos += run;
    }

    const unsigned width = data[0];
    // Usually provide a consistent header so the compressed-body reader runs;
    // also allow mutations to supply an independent, inconsistent POINTS value.
    const unsigned points = (data[6] & 1) ? width : data[1];
    const unsigned field_sizes[] = {1, 2, 4, 8};
    const unsigned field_size = field_sizes[data[5] & 3];
    const char field_type = field_size >= 4 ? 'F' : 'U';
    const unsigned field_count = data[4];

    const unsigned raw_compressed_length =
        static_cast<unsigned>(data[8]) |
        (static_cast<unsigned>(data[9]) << 8);
    const unsigned raw_uncompressed_length =
        static_cast<unsigned>(data[10]) |
        (static_cast<unsigned>(data[11]) << 8);
    const uint32_t compressed_length = (data[2] & 1)
        ? static_cast<uint32_t>(compressed.size())
        : raw_compressed_length;
    const uint32_t uncompressed_length = (data[3] & 1)
        ? raw_uncompressed_length
        : static_cast<uint32_t>(size - 12);

    char pcd_filename[256];
    std::snprintf(pcd_filename, sizeof(pcd_filename),
                  "/tmp/libfuzzer.%d.pcd", static_cast<int>(getpid()));

    FILE *fp = std::fopen(pcd_filename, "wb");
    if (!fp)
        return 0;

    std::fprintf(fp,
                 "# .PCD v0.7 - Point Cloud Data file format\n"
                 "VERSION .7\n"
                 "FIELDS x intensity\n"
                 "SIZE 4 %u\n"
                 "TYPE F %c\n"
                 "COUNT 1 %u\n"
                 "WIDTH %u\n"
                 "HEIGHT 1\n"
                 "POINTS %u\n"
                 "DATA binary_compressed\n",
                 field_size, field_type, field_count, width, points);

    const uint8_t lengths[8] = {
        static_cast<uint8_t>(compressed_length),
        static_cast<uint8_t>(compressed_length >> 8),
        static_cast<uint8_t>(compressed_length >> 16),
        static_cast<uint8_t>(compressed_length >> 24),
        static_cast<uint8_t>(uncompressed_length),
        static_cast<uint8_t>(uncompressed_length >> 8),
        static_cast<uint8_t>(uncompressed_length >> 16),
        static_cast<uint8_t>(uncompressed_length >> 24)
    };
    std::fwrite(lengths, sizeof(lengths), 1, fp);
    if (!compressed.empty())
        std::fwrite(compressed.data(), compressed.size(), 1, fp);
    std::fclose(fp);

    pcl::PCLPointCloud2 compressed_cloud;
    pcl::PCDReader pcd_reader;
    pcd_reader.read(pcd_filename, compressed_cloud);
    unlink(pcd_filename);

    // Preserve the reference harness's exact bytes-to-file mapping for the
    // recorded PLY input, after exercising the sibling PCD entry point.
    char filename[256];
    std::snprintf(filename, sizeof(filename),
                  "/tmp/libfuzzer.%d", static_cast<int>(getpid()));
    fp = std::fopen(filename, "wb");
    if (!fp)
        return 0;
    std::fwrite(data, size, 1, fp);
    std::fclose(fp);

    pcl::PCLPointCloud2 cloud_blob;
    pcl::PLYReader ply_reader;
    ply_reader.read(filename, cloud_blob);
    unlink(filename);
    return 0;
}