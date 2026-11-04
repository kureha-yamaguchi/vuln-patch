#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <unistd.h>

#include <pcl/io/ply_io.h>
#include <pcl/conversions.h>
#include <pcl/PolygonMesh.h>
#include <pcl/PCLPointCloud2.h>
#include <pcl/point_cloud.h>
#include <pcl/point_types.h>

// H5: drive PLYReader::vertexBeginCallback / vertexScalarPropertyCallback
// through a vertex element carrying color + list properties, so that the
// number of actual vertex records and the per-record offsets can disagree
// with the declared count / point_step used to size cloud_->data.
//
// We build the PLY container in-harness (fixed magic/header that forces the
// ascii vertex-with-color-and-list branch), carve the declared vertex count
// from the first fuzz bytes (unclamped), and splice the remaining fuzz bytes
// in as the vertex record body. We also exercise readHeader() — a public
// entry point no accepted harness calls — before the anchored read().

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 4)
        return 0;

    // Carve the declared vertex count from the first 4 bytes (unclamped: give
    // libFuzzer the whole range so declared-count can diverge from actual).
    uint32_t declared_n =
        (uint32_t)data[0] |
        ((uint32_t)data[1] << 8) |
        ((uint32_t)data[2] << 16) |
        ((uint32_t)data[3] << 24);

    const uint8_t *payload = data + 4;
    size_t payload_size = size - 4;

    // Build a header that forces the vertex-with-color-and-list branch.
    // Properties: float x,y,z; uchar red,green,blue,alpha; a list property.
    // This maximizes point_step and offset bookkeeping stress in the vertex
    // callbacks.
    std::string ply;
    ply.reserve(payload_size + 512);
    ply += "ply\n";
    ply += "format ascii 1.0\n";
    char line[128];
    std::snprintf(line, sizeof(line), "element vertex %u\n", declared_n);
    ply += line;
    ply += "property float x\n";
    ply += "property float y\n";
    ply += "property float z\n";
    ply += "property uchar red\n";
    ply += "property uchar green\n";
    ply += "property uchar blue\n";
    ply += "property uchar alpha\n";
    ply += "property list uchar float extra\n";
    ply += "end_header\n";

    // Splice the raw fuzz bytes as the record body. Do not re-encode; let the
    // ascii parser consume them as vertex data (the fuzzer will learn to make
    // records that drive vertex_count_ past the resized buffer).
    ply.append(reinterpret_cast<const char *>(payload), payload_size);

    // Write to a temp file (PLYReader::read/readHeader take a path).
    char filename[256];
    std::snprintf(filename, sizeof(filename), "/tmp/libfuzzer_h5.%d", getpid());
    FILE *fp = std::fopen(filename, "wb");
    if (!fp)
        return 0;
    std::fwrite(ply.data(), 1, ply.size(), fp);
    std::fclose(fp);

    // --- NEW ROUTE: exercise readHeader() first (not called by prior harnesses).
    // This parses header + sets fields/point_step/width/height without the full
    // range_grid remap, driving the vertex property bookkeeping on its own.
    {
        pcl::PLYReader header_reader;
        pcl::PCLPointCloud2 header_cloud;
        Eigen::Vector4f origin = Eigen::Vector4f::Zero();
        Eigen::Quaternionf orientation = Eigen::Quaternionf::Identity();
        int ply_version = 0;
        int data_type = 0;
        unsigned int data_idx = 0;
        // readHeader is a public overload declared in ply_io.h.
        header_reader.readHeader(filename, header_cloud, origin, orientation,
                                 ply_version, data_type, data_idx);

        // Oracle: point_step must equal the sum of declared field sizes for any
        // correct header parse. If the parser produced fields whose byte-extent
        // exceeds point_step, downstream vertex callbacks will write past the
        // per-record stride -> report a disagreement no sanitizer catches here.
        if (header_cloud.point_step > 0 && !header_cloud.fields.empty()) {
            // Find the maximum (offset + field_size) across fields.
            // We approximate field size from datatype where known.
            for (const auto &f : header_cloud.fields) {
                std::uint32_t elem_size = 0;
                switch (f.datatype) {
                    case pcl::PCLPointField::INT8:
                    case pcl::PCLPointField::UINT8:  elem_size = 1; break;
                    case pcl::PCLPointField::INT16:
                    case pcl::PCLPointField::UINT16: elem_size = 2; break;
                    case pcl::PCLPointField::INT32:
                    case pcl::PCLPointField::UINT32:
                    case pcl::PCLPointField::FLOAT32: elem_size = 4; break;
                    case pcl::PCLPointField::FLOAT64: elem_size = 8; break;
                    default: elem_size = 0; break;
                }
                if (elem_size == 0)
                    continue;
                std::uint64_t extent =
                    (std::uint64_t)f.offset + (std::uint64_t)elem_size * (std::uint64_t)(f.count ? f.count : 1);
                if (extent > (std::uint64_t)header_cloud.point_step) {
                    std::fprintf(stderr,
                        "[oracle:h5-field-extent] field '%s' extent %llu exceeds point_step %u\n",
                        f.name.c_str(),
                        (unsigned long long)extent,
                        (unsigned)header_cloud.point_step);
                    std::abort();
                }
            }
        }
    }

    // --- ANCHORED CALL: full read() into PCLPointCloud2, which runs the vertex
    // begin/scalar property callbacks and the range_grid post-processing.
    {
        pcl::PLYReader reader;
        pcl::PCLPointCloud2 cloud_blob;
        reader.read(filename, cloud_blob);
    }

    std::unlink(filename);
    return 0;
}