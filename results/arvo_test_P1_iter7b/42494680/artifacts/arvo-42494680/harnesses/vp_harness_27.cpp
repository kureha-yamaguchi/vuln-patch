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

// H9: drive the input through PLYReader::readHeader (a public entry point no
// accepted harness calls), inspect the header-derived state (fields,
// point_step, width/height) with an independent consistency oracle, and only
// then drive the SAME bytes through the templated loadPLYFile / read path.
//
// The readHeader call parses element/property declarations and computes
// point_step and width*height from the file. readHeader does not touch
// cloud_->data (no resize, no memcpy), so on the recorded PoC it returns a
// header rather than crashing -- that is the new route: we reach region code
// that the memcpy-crash path never evaluates, and we add an oracle that any
// correct implementation must satisfy (point_step must be >= the sum of field
// sizes, and the declared width*height*point_step must relate sanely to the
// cloud produced).

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    char filename[256];
    sprintf(filename, "/tmp/libfuzzer_h9.%d", getpid());

    FILE *fp = fopen(filename, "wb");
    if (!fp)
        return 0;
    if (size)
        fwrite(data, size, 1, fp);
    fclose(fp);

    // --- NEW ROUTE: parse the header only, via the readHeader entry point ---
    {
        pcl::PLYReader header_reader;
        pcl::PCLPointCloud2 header_cloud;
        Eigen::Vector4f origin = Eigen::Vector4f::Zero();
        Eigen::Quaternionf orientation = Eigen::Quaternionf::Identity();
        int ply_version = 0;
        int data_type = 0;
        unsigned int data_idx = 0;

        int ret = header_reader.readHeader(
            filename, header_cloud, origin, orientation,
            ply_version, data_type, data_idx);

        if (ret >= 0) {
            // Independent size-of-type map (sizes of PCLPointField datatypes).
            auto typeSize = [](std::uint8_t dt) -> unsigned long {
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
            };

            // ORACLE: each field must fit inside point_step. If a field's
            // offset + element size exceeds point_step, downstream memcpy /
            // NaN-fill code (the crash region) will index past the record that
            // point_step defines -- a relation any correct header parse must
            // uphold.
            const unsigned long point_step = (unsigned long)header_cloud.point_step;
            for (std::size_t i = 0; i < header_cloud.fields.size(); ++i) {
                const auto &f = header_cloud.fields[i];
                unsigned long esize = typeSize(f.datatype);
                if (esize == 0)
                    continue; // unknown/custom type, skip
                unsigned long cnt = f.count ? f.count : 1u;
                unsigned long span = (unsigned long)f.offset + esize * cnt;
                if (point_step != 0 && span > point_step) {
                    fprintf(stderr,
                        "[oracle:h9-field-span] field '%s' offset=%u "
                        "span=%lu exceeds point_step=%lu\n",
                        f.name.c_str(), f.offset, span, point_step);
                    std::abort();
                }
            }

            // ORACLE: width*height must not silently overflow when multiplied
            // by point_step; the crash region trusts width*height*point_step as
            // the size of data. If that product overflows a size_t the header
            // has produced a self-inconsistent geometry.
            if (point_step != 0 && header_cloud.width != 0 &&
                header_cloud.height != 0) {
                unsigned long w = (unsigned long)header_cloud.width;
                unsigned long h = (unsigned long)header_cloud.height;
                unsigned long wh = w * h;
                if (h != 0 && wh / h != w) {
                    fprintf(stderr,
                        "[oracle:h9-wh-overflow] width*height overflow "
                        "w=%lu h=%lu\n", w, h);
                    std::abort();
                }
                unsigned long total = wh * point_step;
                if (point_step != 0 && total / point_step != wh) {
                    fprintf(stderr,
                        "[oracle:h9-size-overflow] width*height*point_step "
                        "overflow wh=%lu step=%lu\n", wh, point_step);
                    std::abort();
                }
            }
        }
    }

    // --- Drive the SAME bytes deeper through the templated loadPLYFile route,
    //     which calls PLYReader::read (PCLPointCloud2) then fromPCLPointCloud2
    //     against the width/height we just validated (H8/H9 interaction). This
    //     is a different public entry point from the reference harness's
    //     reader.read(filename, cloud_blob). ---
    {
        pcl::PointCloud<pcl::PointXYZ> cloud_xyz;
        pcl::io::loadPLYFile(filename, cloud_xyz);
    }

    unlink(filename);
    return 0;
}