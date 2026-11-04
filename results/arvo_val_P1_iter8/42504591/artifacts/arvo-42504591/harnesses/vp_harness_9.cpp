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
#include <unistd.h>
#include <string>
#include <Eigen/Core>
#include <Eigen/Geometry>

// H4: drive PLYReader::parse via the public readHeader() entry point.
// This reaches ply_parser::parse -> parse_scalar_property -> vertexScalarPropertyCallback
// along the header-parse path, where cloud_->data is sized from the declared
// 'element vertex N' count but the actual number of scalar values fed can exceed it.
//
// Distinct route from the reference harness: it calls reader.read(); we call
// reader.readHeader(...) directly as a separate public entry point, and we
// explicitly carve the declared vertex count into the PLY header so the fuzzer
// can violate the count-vs-data assumption without having to rediscover the format.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 4)
        return 0;

    // Carve a vertex-count field from the first 4 bytes. Give libFuzzer the whole
    // range (no clamp to "safe" values) so it can drive the declared count both
    // far above and far below the actual scalar values present in the payload.
    uint32_t raw = (uint32_t)data[0]
                 | ((uint32_t)data[1] << 8)
                 | ((uint32_t)data[2] << 16)
                 | ((uint32_t)data[3] << 24);
    // Keep allocation from becoming absurd (avoid OOM harness-fault), but still
    // allow mismatch between declared count and actual data lines.
    uint32_t vertex_count = raw % 100000u;

    const uint8_t *payload = data + 4;
    size_t payload_size = size - 4;

    // Build the PLY container in the harness: fixed magic/format/header lines so
    // the library enters the ascii PLY dialect immediately, with the fuzzer's
    // carved count spliced into the 'element vertex' field, and the fuzz bytes
    // spliced in as the property section / data section.
    std::string ply;
    ply.reserve(payload_size + 128);
    ply += "ply\n";
    ply += "format ascii 1.0\n";
    ply += "element vertex ";
    {
        char buf[32];
        snprintf(buf, sizeof(buf), "%u", vertex_count);
        ply += buf;
    }
    ply += "\n";
    ply += "property float x\n";
    ply += "property float y\n";
    ply += "property float z\n";
    ply += "end_header\n";

    // Append the fuzzer-controlled payload as the vertex data section. The number
    // of whitespace-separated scalars here can diverge from vertex_count*3, which
    // is exactly the count-vs-write-count mismatch the root cause describes.
    ply.append(reinterpret_cast<const char *>(payload), payload_size);

    // Write to a temp file (PLYReader public API operates on filenames; same
    // bytes-to-API mapping the reference harness uses, so the recorded PoC still
    // seeds this harness when it mutates into the data section).
    char filename[256];
    snprintf(filename, sizeof(filename), "/tmp/libfuzzer_h4.%d", getpid());

    FILE *fp = fopen(filename, "wb");
    if (!fp)
        return 0;
    if (ply.size())
        fwrite(ply.data(), 1, ply.size(), fp);
    fclose(fp);

    // New route: call readHeader() directly as a public entry point. This drives
    // PLYReader::parse() -> ply_parser::parse() -> parse_scalar_property() and the
    // overflowing vertexScalarPropertyCallback, distinct from reader.read().
    try {
        pcl::PCLPointCloud2 cloud_blob;
        pcl::PLYReader reader;
        Eigen::Vector4f origin = Eigen::Vector4f::Zero();
        Eigen::Quaternionf orientation = Eigen::Quaternionf::Identity();
        int ply_version = 0;
        int data_type = 0;
        unsigned int data_idx = 0;

        reader.readHeader(std::string(filename), cloud_blob, origin, orientation,
                          ply_version, data_type, data_idx, 0);
    } catch (...) {
        unlink(filename);
        return 0;
    }

    unlink(filename);
    return 0;
}