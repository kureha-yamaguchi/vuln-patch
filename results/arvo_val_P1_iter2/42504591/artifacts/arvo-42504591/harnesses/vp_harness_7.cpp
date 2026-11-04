#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <unistd.h>

#include <pcl/io/ply_io.h>
#include <pcl/conversions.h>
#include <pcl/PolygonMesh.h>
#include <pcl/PCLPointCloud2.h>
#include <pcl/point_cloud.h>
#include <pcl/point_types.h>

#include <Eigen/Core>
#include <Eigen/Geometry>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Carve the input exactly as the reference harness does: raw bytes -> file.
    char filename[256];
    sprintf(filename, "/tmp/libfuzzer_ply_hdr.%d", getpid());

    FILE *fp = fopen(filename, "wb");
    if (!fp)
        return 0;
    if (size)
        fwrite(data, 1, size, fp);
    fclose(fp);

    // Route in through readHeader() — a distinct public entry point that drives
    // the same PLY parser (and thus vertexScalarPropertyCallback via
    // parse_scalar_property) but with explicit origin / orientation / version
    // out-parameters. No accepted harness calls readHeader directly.
    {
        pcl::PCLPointCloud2 cloud_blob;
        pcl::PLYReader reader;

        Eigen::Vector4f origin = Eigen::Vector4f::Zero ();
        Eigen::Quaternionf orientation = Eigen::Quaternionf::Identity ();
        int ply_version = 0;
        int data_type = 0;
        unsigned int data_idx = 0;
        int offset = 0;

        // readHeader parses the full header, including property/element
        // definitions, and (for this PoC shape) the scalar property stream,
        // which is where the heap-buffer-overflow originates.
        int ret = reader.readHeader (filename, cloud_blob,
                                     origin, orientation,
                                     ply_version, data_type, data_idx,
                                     offset);

        // Metamorphic / invariant oracle: readHeader sets
        //   cloud_->row_step = cloud_->point_step * cloud_->width;
        // Any correct parse must keep this relation consistent. If the header
        // was accepted (ret == 0) but the relation is violated, the sizing math
        // that feeds the overflow site has gone wrong in a way ASan may not see.
        if (ret == 0) {
            const std::uint64_t expected =
                static_cast<std::uint64_t>(cloud_blob.point_step) *
                static_cast<std::uint64_t>(cloud_blob.width);
            if (static_cast<std::uint64_t>(cloud_blob.row_step) != expected) {
                fprintf(stderr,
                        "[oracle:row_step] row_step=%llu != point_step*width=%llu "
                        "(point_step=%u width=%u height=%u)\n",
                        static_cast<unsigned long long>(cloud_blob.row_step),
                        static_cast<unsigned long long>(expected),
                        cloud_blob.point_step, cloud_blob.width,
                        cloud_blob.height);
                std::abort();
            }

            // Second invariant: the number of vertex fields the header declared
            // must not imply a per-point stride larger than point_step. A
            // declared field whose offset+size overruns point_step is exactly
            // the condition that lets vertexScalarPropertyCallback's memcpy
            // write past cloud_->data.
            for (const auto &field : cloud_blob.fields) {
                // fieldSize is bytes per element of this field's datatype.
                std::uint32_t elem = 0;
                switch (field.datatype) {
                    case pcl::PCLPointField::INT8:
                    case pcl::PCLPointField::UINT8:   elem = 1; break;
                    case pcl::PCLPointField::INT16:
                    case pcl::PCLPointField::UINT16:  elem = 2; break;
                    case pcl::PCLPointField::INT32:
                    case pcl::PCLPointField::UINT32:
                    case pcl::PCLPointField::FLOAT32: elem = 4; break;
                    case pcl::PCLPointField::FLOAT64: elem = 8; break;
                    default: elem = 0; break;
                }
                if (elem == 0)
                    continue;
                const std::uint64_t end =
                    static_cast<std::uint64_t>(field.offset) +
                    static_cast<std::uint64_t>(elem) *
                    static_cast<std::uint64_t>(field.count ? field.count : 1);
                if (cloud_blob.point_step != 0 &&
                    end > static_cast<std::uint64_t>(cloud_blob.point_step)) {
                    fprintf(stderr,
                            "[oracle:field_overrun] field '%s' offset=%u end=%llu "
                            "exceeds point_step=%u\n",
                            field.name.c_str(), field.offset,
                            static_cast<unsigned long long>(end),
                            cloud_blob.point_step);
                    std::abort();
                }
            }
        }
    }

    unlink(filename);
    return 0;
}