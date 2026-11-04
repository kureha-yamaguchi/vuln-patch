#include <pcl/io/ply_io.h>
#include <pcl/conversions.h>
#include <pcl/PolygonMesh.h>
#include <pcl/PCLPointCloud2.h>
#include <pcl/point_cloud.h>
#include <pcl/point_types.h>

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <unistd.h>

static bool write_file(const char *path, const void *buf, size_t len) {
    FILE *fp = fopen(path, "wb");
    if (!fp)
        return false;
    if (len)
        fwrite(buf, len, 1, fp);
    fclose(fp);
    return true;
}

// H4 variant: synthesize a PLY whose vertex element carries colour / intensity
// style properties (uchar red/green/blue/alpha, intensity, rgb, ...) with a
// fuzzer-owned vertex count and a fuzzer-owned body.
static std::string build_color_ply(const uint8_t *data, size_t size) {
    static const char *formats[3] = {"ascii", "binary_little_endian",
                                     "binary_big_endian"};
    uint8_t fmt = data[0] % 3;
    uint8_t mask = data[1];
    uint32_t n = static_cast<uint32_t>(data[2]) |
                 (static_cast<uint32_t>(data[3]) << 8);

    std::string h;
    h += "ply\nformat ";
    h += formats[fmt];
    h += " 1.0\nelement vertex ";
    h += std::to_string(n);
    h += "\n";
    if (mask & 0x01) h += "property float x\n";
    if (mask & 0x02) h += "property uchar red\n";
    if (mask & 0x04) h += "property uchar green\n";
    if (mask & 0x08) h += "property uchar blue\n";
    if (mask & 0x10) h += "property uchar alpha\n";
    if (mask & 0x20) {
        if (mask & 0x80)
            h += "property float intensity\n";
        else
            h += "property uchar intensity\n";
    }
    if (mask & 0x40) h += "property int rgb\n";
    if ((mask & 0x0e) == 0) {
        // always keep at least the colour triple so the colour callback runs
        h += "property uchar red\nproperty uchar green\nproperty uchar blue\n";
    }
    h += "end_header\n";
    h.append(reinterpret_cast<const char *>(data + 4), size - 4);
    return h;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    char filename[256];
    char varname[256];
    snprintf(filename, sizeof(filename), "/tmp/libfuzzer.%d", getpid());
    snprintf(varname, sizeof(varname), "/tmp/libfuzzer.color.%d", getpid());

    // 1) Variant route (H4): colour/intensity vertex properties, loaded via
    //    pcl::io::loadPLYFile into a PCLPointCloud2.
    if (size >= 4) {
        std::string variant = build_color_ply(data, size);
        if (write_file(varname, variant.data(), variant.size())) {
            pcl::PCLPointCloud2 vcloud;
            pcl::io::loadPLYFile(std::string(varname), vcloud);
            unlink(varname);
        }
    }

    // 2) Anchor: raw input bytes written verbatim, exactly like the reference
    //    harness, but entered through readHeader directly (which parses the
    //    whole body into the header-sized buffer).
    if (!write_file(filename, data, size))
        return 0;

    {
        pcl::PLYReader reader;
        pcl::PCLPointCloud2 cloud;
        Eigen::Vector4f origin;
        Eigen::Quaternionf orientation;
        int ply_version = 0;
        int data_type = 0;
        unsigned int data_idx = 0;
        reader.readHeader(std::string(filename), cloud, origin, orientation,
                          ply_version, data_type, data_idx, 0);
    }

    // 3) Mesh route: same bytes through the PolygonMesh overload, which also
    //    walks vertex properties and face lists.
    {
        pcl::PLYReader reader;
        pcl::PolygonMesh mesh;
        reader.read(std::string(filename), mesh, 0);
    }

    unlink(filename);
    return 0;
}