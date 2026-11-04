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

// H9 route: drive the fuzz bytes through PLYReader::readHeader FIRST (a public
// entry point no accepted harness calls), inspect the header-derived state
// (fields, point_step, width, height) and apply a metamorphic oracle that any
// correct implementation must satisfy, THEN call the templated loadPLYFile /
// PolygonMesh entry points (which internally invoke readHeader + read) so the
// fuzzer explores those sibling paths on the fixed build.

static unsigned long fieldTypeSize(int dt) {
    using namespace pcl;
    switch (dt) {
        case pcl::PCLPointField::INT8:
        case pcl::PCLPointField::UINT8:
            return 1;
        case pcl::PCLPointField::INT16:
        case pcl::PCLPointField::UINT16:
            return 2;
        case pcl::PCLPointField::INT32:
        case pcl::PCLPointField::UINT32:
        case pcl::PCLPointField::FLOAT32:
            return 4;
        case pcl::PCLPointField::FLOAT64:
            return 8;
        default:
            return 0;
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    // Write the fuzz bytes verbatim to a temp file, exactly as the reference
    // harness maps (data,size) -> API input. No prefix, no re-encoding.
    char filename[256];
    snprintf(filename, sizeof(filename), "/tmp/libfuzzer_h9.%d", getpid());
    FILE *fp = fopen(filename, "wb");
    if (!fp)
        return 0;
    fwrite(data, 1, size, fp);
    fclose(fp);

    const std::string path(filename);

    // ---- NEW ROUTE: readHeader directly (public entry point) ----
    {
        pcl::PLYReader header_reader;
        pcl::PCLPointCloud2 header_cloud;
        Eigen::Vector4f origin = Eigen::Vector4f::Zero();
        Eigen::Quaternionf orientation = Eigen::Quaternionf::Identity();
        int ply_version = 0;
        int data_type = 0;
        unsigned int data_idx = 0;

        int res = header_reader.readHeader(path, header_cloud, origin,
                                           orientation, ply_version,
                                           data_type, data_idx);

        if (res >= 0) {
            // Metamorphic / consistency oracle on header-derived state.
            // Relation true of ANY correct PLY header parse: point_step must be
            // >= the sum of the sizes of all declared fields, and the declared
            // cloud dimensions (width*height) must not imply a data footprint
            // that overflows the header's own accounting.
            unsigned long sum_field_sizes = 0;
            bool bad_field = false;
            for (std::size_t i = 0; i < header_cloud.fields.size(); ++i) {
                unsigned long ts = fieldTypeSize(header_cloud.fields[i].datatype);
                unsigned long count = header_cloud.fields[i].count;
                if (ts == 0) {
                    // unknown datatype slipped through header parsing
                    continue;
                }
                sum_field_sizes += ts * count;
                // offset + this field's footprint must fit inside point_step
                unsigned long field_end =
                    (unsigned long)header_cloud.fields[i].offset + ts * count;
                if (header_cloud.point_step != 0 &&
                    field_end > (unsigned long)header_cloud.point_step) {
                    bad_field = true;
                }
            }

            if (header_cloud.point_step != 0 &&
                sum_field_sizes > (unsigned long)header_cloud.point_step) {
                fprintf(stderr,
                        "[oracle:h9-pointstep] sum of field sizes %lu exceeds "
                        "point_step %u\n",
                        sum_field_sizes, header_cloud.point_step);
                std::abort();
            }

            if (bad_field) {
                fprintf(stderr,
                        "[oracle:h9-fieldoffset] a field offset+size exceeds "
                        "point_step %u\n",
                        header_cloud.point_step);
                std::abort();
            }

            // row_step must equal width*point_step for a well-formed header.
            if (header_cloud.point_step != 0 && header_cloud.width != 0) {
                unsigned long expected_row =
                    (unsigned long)header_cloud.width *
                    (unsigned long)header_cloud.point_step;
                if ((unsigned long)header_cloud.row_step != expected_row &&
                    header_cloud.row_step != 0) {
                    fprintf(stderr,
                            "[oracle:h9-rowstep] row_step %u != width*point_step "
                            "%lu\n",
                            header_cloud.row_step, expected_row);
                    std::abort();
                }
            }
        }
    }

    // ---- Drive the same bytes through the PolygonMesh overload of read ----
    // (sibling entry point: PLYReader::read(PolygonMesh)), which re-runs
    // readHeader + the range_grid remap on the same parsed state.
    {
        pcl::PLYReader mesh_reader;
        pcl::PolygonMesh mesh;
        mesh_reader.read(path, mesh);
    }

    // ---- Templated loadPLYFile path: readHeader + read + fromPCLPointCloud2 ----
    // This trusts width/height derived in the header; an inconsistent header
    // (range_grid without a matching vertex element) is exactly the H9 case.
    {
        pcl::PointCloud<pcl::PointXYZ> cloud_xyz;
        pcl::io::loadPLYFile<pcl::PointXYZ>(path, cloud_xyz);
    }

    unlink(filename);
    return 0;
}