#include <pcl/io/ply_io.h>
#include <pcl/conversions.h>
#include <pcl/PolygonMesh.h>
#include <pcl/PCLPointCloud2.h>
#include <pcl/point_cloud.h>
#include <pcl/point_types.h>

#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <string>
#include <unistd.h>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 8 || size > 32768)
        return 0;

    // Keep the binary-little-endian vertex dialect fixed while varying the
    // unsigned-char property names and the order in which callbacks see them.
    static const char *const names[] = {
        "green", "blue", "alpha", "red",
        "diffuse_green", "diffuse_blue", "diffuse_alpha", "diffuse_red",
        "g", "b", "a", "r", "rgb", "rgba", "opacity", "intensity"
    };

    std::string arbitrary_name;
    for (size_t i = 4; i < size && arbitrary_name.size() < 64; ++i) {
        const unsigned char c = data[i];
        if (!((c >= 'a' && c <= 'z') ||
              (c >= 'A' && c <= 'Z') ||
              (c >= '0' && c <= '9') || c == '_'))
            break;
        arbitrary_name.push_back(static_cast<char>(c));
    }

    const unsigned count = 2 + (data[1] & 3);
    const unsigned insertion = data[3] % (count + 1);
    std::string variant =
        "ply\n"
        "format binary_little_endian 1.0\n"
        "element vertex 1\n"
        "property float x\n"
        "property float y\n"
        "property float z\n";

    for (unsigned i = 0; i <= count; ++i) {
        if (i == insertion && !arbitrary_name.empty()) {
            variant += "property uchar ";
            variant += arbitrary_name;
            variant += '\n';
        }
        if (i < count) {
            variant += "property uchar ";
            variant += names[data[i == 0 ? 0 : i + 1] & 15];
            variant += '\n';
        }
    }
    variant += "end_header\n";
    variant.append(reinterpret_cast<const char *>(data), size);

    char variant_path[256];
    char raw_path[256];
    std::snprintf(variant_path, sizeof(variant_path),
                  "/tmp/libfuzzer.%d.color-variant", getpid());
    std::snprintf(raw_path, sizeof(raw_path),
                  "/tmp/libfuzzer.%d", getpid());

    FILE *fp = std::fopen(variant_path, "wb");
    if (!fp)
        return 0;
    const bool variant_written =
        std::fwrite(variant.data(), 1, variant.size(), fp) == variant.size();
    std::fclose(fp);
    if (!variant_written) {
        unlink(variant_path);
        return 0;
    }

    // Take the header-only public entry point first, so its property-definition
    // callbacks run before the original PoC can reach the full-read path.
    pcl::PCLPointCloud2 variant_cloud;
    pcl::PLYReader variant_reader;
    Eigen::Vector4f origin;
    Eigen::Quaternionf orientation;
    int file_version = 0;
    int data_type = 0;
    unsigned int data_index = 0;
    variant_reader.readHeader(variant_path, variant_cloud, origin, orientation,
                              file_version, data_type, data_index, 0);
    unlink(variant_path);

    // Preserve the reference harness's unmodified bytes-to-file-to-read
    // mapping for the recorded PoC and mutations of it.
    fp = std::fopen(raw_path, "wb");
    if (!fp)
        return 0;
    const bool raw_written = std::fwrite(data, size, 1, fp) == 1;
    std::fclose(fp);
    if (raw_written) {
        pcl::PCLPointCloud2 cloud_blob;
        pcl::PLYReader reader;
        reader.read(raw_path, cloud_blob);
    }
    unlink(raw_path);
    return 0;
}