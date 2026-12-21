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
    if (size < 16 || size > (1u << 20))
        return 0;

    char filename[256];
    char ascii_filename[256];
    std::snprintf(filename, sizeof(filename), "/tmp/libfuzzer.%d", getpid());
    std::snprintf(ascii_filename, sizeof(ascii_filename),
                  "/tmp/libfuzzer.%d.ascii", getpid());

    // Preserve the reference harness's verbatim bytes-to-file mapping.
    FILE *fp = std::fopen(filename, "wb");
    if (!fp)
        return 0;
    std::fwrite(data, size, 1, fp);
    std::fclose(fp);

    const unsigned vertices = 1u + data[5] % 7u;
    const unsigned cols = 1u + data[6] % 3u;
    const unsigned rows = 1u + data[7] % 3u;
    const unsigned layout = data[4] & 3u;

    fp = std::fopen(ascii_filename, "wb");
    if (fp) {
        std::fprintf(fp,
                     "ply\n"
                     "format ascii 1.0\n"
                     "obj_info num_cols %u\n"
                     "obj_info num_rows %u\n"
                     "element vertex %u\n"
                     "property float x\n"
                     "property float y\n"
                     "property float z\n",
                     cols, rows, vertices);
        if (layout & 1u)
            std::fputs("property uchar intensity\n", fp);
        if (layout & 2u)
            std::fputs("property double confidence\n", fp);
        std::fprintf(fp,
                     "element range_grid %u\n"
                     "property list uchar int vertex_indices\n"
                     "end_header\n",
                     cols * rows);

        for (unsigned v = 0; v < vertices; ++v) {
            for (unsigned field = 0; field < 3; ++field) {
                const int value =
                    static_cast<int>(data[(24u + 5u * v + field) % size]) - 128;
                std::fprintf(fp, "%d%c", value, field == 2 ? '\n' : ' ');
            }
            // The optional properties belong on the same vertex record.
            // Emit them by replacing the newline above with a complete
            // record below when either property is present.
        }
        std::fclose(fp);

        // Reopen and emit complete records for layouts with extra properties.
        // The header remains unchanged; this avoids changing the verbatim
        // input file used by the anchored call.
        if (layout != 0) {
            fp = std::fopen(ascii_filename, "wb");
            if (fp) {
                std::fprintf(fp,
                             "ply\n"
                             "format ascii 1.0\n"
                             "obj_info num_cols %u\n"
                             "obj_info num_rows %u\n"
                             "element vertex %u\n"
                             "property float x\n"
                             "property float y\n"
                             "property float z\n",
                             cols, rows, vertices);
                if (layout & 1u)
                    std::fputs("property uchar intensity\n", fp);
                if (layout & 2u)
                    std::fputs("property double confidence\n", fp);
                std::fprintf(fp,
                             "element range_grid %u\n"
                             "property list uchar int vertex_indices\n"
                             "end_header\n",
                             cols * rows);

                for (unsigned v = 0; v < vertices; ++v) {
                    for (unsigned field = 0; field < 3; ++field)
                        std::fprintf(
                            fp, "%d ",
                            static_cast<int>(
                                data[(24u + 5u * v + field) % size]) - 128);
                    if (layout & 1u)
                        std::fprintf(
                            fp, "%u ",
                            static_cast<unsigned>(
                                data[(24u + 5u * v + 3u) % size]));
                    if (layout & 2u)
                        std::fprintf(
                            fp, "%d ",
                            static_cast<int>(
                                data[(24u + 5u * v + 4u) % size]) - 128);
                    std::fputc('\n', fp);
                }
            }
        } else {
            fp = std::fopen(ascii_filename, "ab");
        }

        if (fp) {
            for (unsigned cell = 0; cell < cols * rows; ++cell) {
                const unsigned count = data[(12u + cell) % size] % 3u;
                std::fprintf(fp, "%u", count);
                for (unsigned j = 0; j < count; ++j) {
                    const size_t base = 8u + 8u * cell + 4u * j;
                    const uint32_t raw =
                        static_cast<uint32_t>(data[base % size]) |
                        (static_cast<uint32_t>(data[(base + 1u) % size])
                         << 8) |
                        (static_cast<uint32_t>(data[(base + 2u) % size])
                         << 16) |
                        (static_cast<uint32_t>(data[(base + 3u) % size])
                         << 24);
                    const int64_t index =
                        raw <= 0x7fffffffu
                            ? static_cast<int64_t>(raw)
                            : static_cast<int64_t>(raw) - (int64_t{1} << 32);
                    std::fprintf(fp, " %lld",
                                 static_cast<long long>(index));
                }
                std::fputc('\n', fp);
            }
            std::fclose(fp);

            // Exercise the ASCII range-grid branch and the explicit-output
            // overload before the recorded PoC can crash the anchored call.
            pcl::PCLPointCloud2 ascii_cloud;
            pcl::PLYReader ascii_reader;
            Eigen::Matrix<float, 4, 1, 0, 4, 1> origin =
                Eigen::Matrix<float, 4, 1, 0, 4, 1>::Zero();
            Eigen::Quaternion<float, 0> orientation =
                Eigen::Quaternion<float, 0>::Identity();
            int ply_version = 0;
            ascii_reader.read(ascii_filename, ascii_cloud, origin,
                              orientation, ply_version, 0);

            pcl::PCLPointCloud2 ascii_cloud_default;
            pcl::PLYReader default_ascii_reader;
            default_ascii_reader.read(ascii_filename, ascii_cloud_default);
        }
        unlink(ascii_filename);
    }

    pcl::PCLPointCloud2 cloud_blob;
    pcl::PLYReader reader;
    reader.read(filename, cloud_blob);
    unlink(filename);
    return 0;
}