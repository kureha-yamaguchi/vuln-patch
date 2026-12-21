#include <pcl/io/ply_io.h>
#include <pcl/conversions.h>
#include <pcl/PolygonMesh.h>
#include <pcl/PCLPointCloud2.h>
#include <pcl/point_cloud.h>
#include <pcl/point_types.h>

#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <unistd.h>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 8 || size > (1u << 20))
        return 0;

    char raw_filename[256];
    char header_filename[256];
    std::snprintf(raw_filename, sizeof(raw_filename),
                  "/tmp/libfuzzer.%d", getpid());
    std::snprintf(header_filename, sizeof(header_filename),
                  "/tmp/libfuzzer.header.%d", getpid());

    // Preserve the reference harness's byte-for-byte file mapping for the
    // recorded input. Exercise the constructed header through readHeader
    // before reaching this anchored read.
    FILE *fp = std::fopen(raw_filename, "wb");
    if (!fp)
        return 0;
    const bool raw_written = std::fwrite(data, size, 1, fp) == 1;
    std::fclose(fp);
    if (!raw_written) {
        unlink(raw_filename);
        return 0;
    }

    fp = std::fopen(header_filename, "wb");
    if (!fp) {
        unlink(raw_filename);
        return 0;
    }

    static const char prefix[] =
        "ply\n"
        "format binary_little_endian 1.0\n"
        "element vertex 1\n"
        "property float x\n"
        "property float y\n"
        "property float z\n";
    std::fwrite(prefix, sizeof(prefix) - 1, 1, fp);

    static const char *const color_names[] = {
        "red", "green", "blue", "alpha"
    };
    unsigned order[] = {0, 1, 2, 3};
    auto swap_order = [&](unsigned a, unsigned b) {
        unsigned tmp = order[a];
        order[a] = order[b];
        order[b] = tmp;
    };

    // The seed's initial bytes select the ordinary order. Mutations can put
    // dependent color properties first, or change their names independently.
    if (data[0] & 1) swap_order(0, 3);
    if (data[1] & 1) swap_order(0, 2);
    if (data[2] & 2) swap_order(1, 3);
    if (data[3] & 1) swap_order(1, 2);

    for (unsigned i = 0; i < 4; ++i) {
        unsigned name = order[i];
        if (data[0] & 2)
            name = (name + (data[4 + i] & 3)) & 3;

        static const char declaration[] = "property uchar ";
        std::fwrite(declaration, sizeof(declaration) - 1, 1, fp);
        std::fwrite(color_names[name], std::strlen(color_names[name]), 1, fp);
        std::fputc('\n', fp);
    }

    static const char end_header[] = "end_header\n";
    std::fwrite(end_header, sizeof(end_header) - 1, 1, fp);
    std::fwrite(data, size, 1, fp);
    std::fclose(fp);

    pcl::PCLPointCloud2 header_cloud;
    pcl::PLYReader header_reader;
    Eigen::Vector4f origin;
    Eigen::Quaternionf orientation;
    int file_version = 0;
    int data_type = 0;
    unsigned int data_index = 0;
    header_reader.readHeader(header_filename, header_cloud, origin,
                             orientation, file_version, data_type,
                             data_index, 0);
    unlink(header_filename);

    pcl::PCLPointCloud2 cloud_blob;
    pcl::PLYReader reader;
    reader.read(raw_filename, cloud_blob);
    unlink(raw_filename);
    return 0;
}