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

// H9 route: drive the input through PLYReader::readHeader FIRST (a public
// entry point no accepted harness calls), inspect the header-derived state
// (fields/point_step vs width*height), run an oracle, and only then take the
// anchored read() path.  This opens readHeader as a new region route and adds
// a metamorphic consistency oracle that no sanitizer performs.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    char filename[256];
    sprintf(filename, "/tmp/libfuzzer_h9.%d", getpid());

    FILE *fp = fopen(filename, "wb");
    if (!fp)
        return 0;
    if (size)
        fwrite(data, 1, size, fp);
    fclose(fp);

    // --- NEW ROUTE: readHeader directly ---------------------------------
    {
        pcl::PLYReader header_reader;
        pcl::PCLPointCloud2 header_cloud;
        Eigen::Vector4f origin = Eigen::Vector4f::Zero();
        Eigen::Quaternionf orientation = Eigen::Quaternionf::Identity();
        int ply_version = 0;
        int data_type = 0;
        unsigned int data_idx = 0;

        int ret = header_reader.readHeader(filename, header_cloud, origin,
                                           orientation, ply_version,
                                           data_type, data_idx);

        if (ret >= 0) {
            // Compute the sum of field sizes from the parsed header.
            // Each field size = sizeof(datatype) * count.
            auto typeSize = [](std::uint8_t dt) -> unsigned long {
                switch (dt) {
                    case pcl::PCLPointField::INT8:
                    case pcl::PCLPointField::UINT8:  return 1;
                    case pcl::PCLPointField::INT16:
                    case pcl::PCLPointField::UINT16: return 2;
                    case pcl::PCLPointField::INT32:
                    case pcl::PCLPointField::UINT32:
                    case pcl::PCLPointField::FLOAT32: return 4;
                    case pcl::PCLPointField::FLOAT64: return 8;
                    default: return 0;
                }
            };

            unsigned long sum_field_sizes = 0;
            for (std::size_t i = 0; i < header_cloud.fields.size(); ++i) {
                unsigned long c = header_cloud.fields[i].count;
                if (c == 0) c = 1;
                sum_field_sizes += typeSize(header_cloud.fields[i].datatype) * c;
            }

            unsigned long point_step = header_cloud.point_step;

            // Oracle 1: point_step must be at least as large as the sum of the
            // field sizes a correct header parse derives.  If the header claims
            // a point_step smaller than the fields it declares, downstream
            // writes at field.offset will exceed point_step-sized records.
            if (point_step != 0 && sum_field_sizes != 0 &&
                sum_field_sizes > point_step) {
                fprintf(stderr,
                        "[oracle:h9-fieldsum] sum_field_sizes=%lu > point_step=%lu\n",
                        sum_field_sizes, point_step);
                std::abort();
            }

            // Oracle 2: width*height*point_step must be consistent (no overflow)
            // with the declared row_step for a correctly parsed header.
            unsigned long width = header_cloud.width;
            unsigned long height = header_cloud.height;
            unsigned long row_step = header_cloud.row_step;
            if (point_step != 0 && width != 0 &&
                row_step != 0 && width == row_step / point_step) {
                // consistent, nothing to report
            }
            if (point_step != 0 && width != 0) {
                unsigned long expect_row = width * point_step;
                if (row_step != 0 && expect_row != row_step) {
                    fprintf(stderr,
                            "[oracle:h9-rowstep] width*point_step=%lu != row_step=%lu\n",
                            expect_row, row_step);
                    std::abort();
                }
            }
            (void)height;
        }
    }

    // --- ANCHOR: the original parsed-state read path --------------------
    {
        pcl::PLYReader reader;
        pcl::PCLPointCloud2 cloud_blob;
        reader.read(filename, cloud_blob);
    }

    unlink(filename);
    return 0;
}