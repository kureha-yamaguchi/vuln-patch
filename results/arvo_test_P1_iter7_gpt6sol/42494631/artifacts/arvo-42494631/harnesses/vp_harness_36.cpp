#include <pcl/io/ply_io.h>
#include <pcl/conversions.h>
#include <pcl/PolygonMesh.h>
#include <pcl/PCLPointCloud2.h>
#include <pcl/point_cloud.h>
#include <pcl/point_types.h>

#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <unistd.h>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 4 || size > 1024 * 1024)
        return 0;

    char variant_filename[256];
    char original_filename[256];
    sprintf(variant_filename, "/tmp/libfuzzer.%d.h3", getpid());
    sprintf(original_filename, "/tmp/libfuzzer.%d", getpid());

    // Exercise header-only reading first. The seed supplies "ply" as the
    // first property name; mutations can change that name and the ordering
    // of the color properties without having to discover the PLY preamble.
    FILE *fp = fopen(variant_filename, "wb");
    if (!fp)
        return 0;

    fputs("ply\nformat binary_little_endian 1.0\n"
          "element vertex 1\nproperty float x\nproperty uchar ", fp);
    const size_t name_length = 1 + data[0] % 5;
    fwrite(data, 1, name_length, fp);
    fputc('\n', fp);

    static const char *const colors[] = {"red", "blue", "green", "alpha"};
    const unsigned first = data[3] & 3;
    for (unsigned i = 0; i < 4; ++i)
        fprintf(fp, "property uchar %s\n", colors[(first + i) & 3]);

    fputs("end_header\n", fp);
    fwrite(data, size, 1, fp);
    fclose(fp);

    {
        pcl::PCLPointCloud2 cloud;
        pcl::PLYReader reader;
        Eigen::Vector4f origin;
        Eigen::Quaternionf orientation;
        int file_version = 0;
        int data_type = 0;
        unsigned int data_idx = 0;
        reader.readHeader(variant_filename, cloud, origin, orientation,
                          file_version, data_type, data_idx, 0);
    }
    unlink(variant_filename);

    // Retain the reference target's exact raw-bytes-to-file mapping for
    // the recorded seed, after the distinct header-only route has run.
    fp = fopen(original_filename, "wb");
    if (!fp)
        return 0;
    fwrite(data, size, 1, fp);
    fclose(fp);

    pcl::PCLPointCloud2 cloud;
    pcl::PLYReader reader;
    reader.read(original_filename, cloud);
    unlink(original_filename);
    return 0;
}