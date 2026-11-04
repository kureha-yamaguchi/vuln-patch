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

#include <Eigen/Geometry>

// H9: drive the PoC bytes into PLYReader::readHeader (a path the reference
// harness never calls) BEFORE the known-crashing read(), so on the fixed
// build the fuzzer explores readHeader; and add an oracle that cross-checks
// readHeader's advertised geometry (point_step / width*height) against what
// read() actually fills into cloud_->data.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Keep the reference harness's byte-to-API mapping: write the raw bytes
    // to a file and hand that filename to the PLY reader.
    char filename[256];
    sprintf(filename, "/tmp/libfuzzer_h9.%d", getpid());

    FILE *fp = fopen(filename, "wb");
    if (!fp)
        return 0;
    if (size)
        fwrite(data, size, 1, fp);
    fclose(fp);

    const std::string path(filename);

    // ---- NEW ROUTE: PLYReader::readHeader ------------------------------
    // This public entry point is not called by any accepted harness.
    {
        pcl::PLYReader reader;
        pcl::PCLPointCloud2 header_cloud;
        Eigen::Vector4f origin = Eigen::Vector4f::Zero();
        Eigen::Quaternionf orientation = Eigen::Quaternionf::Identity();
        int ply_version = 0;
        int data_type = 0;
        unsigned int data_idx = 0;

        // readHeader parses the header, builds cloud.fields / point_step and
        // sets width/height from the vertex or range_grid declarations.
        int hdr_ret = reader.readHeader(path, header_cloud, origin, orientation,
                                        ply_version, data_type, data_idx);

        if (hdr_ret >= 0) {
            // Oracle: point_step should equal the sum of the field sizes.
            // This relation holds for any correct PLY header interpretation.
            // If it disagrees, downstream read() will index data incorrectly.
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

            unsigned long max_end = 0;
            for (size_t i = 0; i < header_cloud.fields.size(); ++i) {
                unsigned long ts = typeSize(header_cloud.fields[i].datatype);
                unsigned long cnt = header_cloud.fields[i].count;
                if (cnt == 0) cnt = 1;
                unsigned long end = (unsigned long)header_cloud.fields[i].offset + ts * cnt;
                if (end > max_end)
                    max_end = end;
            }

            // A correct header must advertise a point_step large enough to
            // hold every declared field. If not, every per-point copy in the
            // reader runs off the end of its buffer.
            if (header_cloud.point_step != 0 &&
                max_end != 0 &&
                max_end > (unsigned long)header_cloud.point_step) {
                fprintf(stderr,
                        "[oracle:h9-pointstep] field end %lu exceeds point_step %u\n",
                        max_end, (unsigned)header_cloud.point_step);
                std::abort();
            }

            // Oracle: row_step must equal point_step * width for a consistent
            // header. A mismatch means width/height do not describe the data
            // layout the fields imply, which the range_grid remap trusts.
            if (header_cloud.point_step != 0 && header_cloud.width != 0) {
                unsigned long expect_row =
                    (unsigned long)header_cloud.point_step *
                    (unsigned long)header_cloud.width;
                if (header_cloud.row_step != 0 &&
                    (unsigned long)header_cloud.row_step != expect_row) {
                    fprintf(stderr,
                            "[oracle:h9-rowstep] row_step %u != point_step*width %lu\n",
                            (unsigned)header_cloud.row_step, expect_row);
                    std::abort();
                }
            }
        }
    }

    // ---- ANCHOR: the known-crashing full read on the same bytes --------
    {
        pcl::PLYReader reader2;
        pcl::PCLPointCloud2 cloud_blob;
        reader2.read(path, cloud_blob);

        // Oracle: after a successful read, data must be large enough for the
        // advertised organized geometry. read()'s range_grid remap sets
        // width/height but the data must cover width*height*point_step.
        if (cloud_blob.point_step != 0 &&
            cloud_blob.width != 0 && cloud_blob.height != 0) {
            unsigned long need = (unsigned long)cloud_blob.point_step *
                                 (unsigned long)cloud_blob.width *
                                 (unsigned long)cloud_blob.height;
            if (cloud_blob.data.size() < need) {
                fprintf(stderr,
                        "[oracle:h9-datasize] data %lu < width*height*point_step %lu\n",
                        (unsigned long)cloud_blob.data.size(), need);
                std::abort();
            }
        }
    }

    unlink(filename);
    return 0;
}