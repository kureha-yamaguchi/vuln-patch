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

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Write the fuzz bytes to a temp file exactly like the reference harness
    // (same byte-to-API mapping so the recorded PoC remains a valid seed).
    char filename[256];
    sprintf(filename, "/tmp/libfuzzer.%d", getpid());

    FILE *fp = fopen(filename, "wb");
    if (!fp)
        return 0;
    if (size)
        fwrite(data, size, 1, fp);
    fclose(fp);

    std::string path(filename);

    // ---------------------------------------------------------------
    // NEW ROUTE (H9): drive the bytes through PLYReader::readHeader
    // FIRST, a public entry point no accepted harness calls, and run
    // real work on its results, before the anchored read() call.
    // readHeader builds cloud.fields and point_step from the parsed
    // properties and sets width/height from vertex/range_grid counts.
    // We then cross-check the header-derived invariants: point_step
    // should equal the sum of the field sizes, and width*height*
    // point_step should relate to the eventual data size.
    // ---------------------------------------------------------------
    {
        pcl::PLYReader header_reader;
        pcl::PCLPointCloud2 header_cloud;
        Eigen::Vector4f origin = Eigen::Vector4f::Zero();
        Eigen::Quaternionf orientation = Eigen::Quaternionf::Identity();
        int ply_version = 0;
        int data_type = 0;
        unsigned int data_idx = 0;

        int hres = header_reader.readHeader(path, header_cloud, origin,
                                            orientation, ply_version,
                                            data_type, data_idx);

        if (hres >= 0) {
            // Compute the sum of individual field sizes from the parsed
            // header. pcl::PCLPointField::datatype encodes the element
            // type; map it to a byte size (same table PCL uses).
            auto typeSize = [](pcl::uint8_t dt) -> unsigned long {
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

            unsigned long sum_field_bytes = 0;
            bool have_unknown = false;
            for (std::size_t i = 0; i < header_cloud.fields.size(); ++i) {
                unsigned long fs = typeSize(header_cloud.fields[i].datatype);
                if (fs == 0)
                    have_unknown = true;
                unsigned long cnt = header_cloud.fields[i].count;
                if (cnt == 0)
                    cnt = 1;
                sum_field_bytes += fs * cnt;
            }

            // Oracle: point_step must be at least the sum of declared
            // field sizes for any correct header (fields live inside a
            // point record of point_step bytes). A header where
            // point_step < sum-of-field-sizes means later per-field
            // writes/reads at field.offset will index past point_step
            // and off the resized data buffer -- the exact assumption
            // the range_grid copy and the vertex callbacks rely on.
            if (!have_unknown && header_cloud.point_step > 0 &&
                sum_field_bytes > header_cloud.point_step) {
                fprintf(stderr,
                        "[oracle:H9-pointstep] point_step=%lu < sum(field sizes)=%lu\n",
                        (unsigned long)header_cloud.point_step,
                        sum_field_bytes);
                std::abort();
            }

            // Oracle: a field offset plus its own size must never exceed
            // point_step; otherwise a write at field.offset within a
            // point record overflows into the next record (or past the
            // buffer for the last record).
            if (!have_unknown && header_cloud.point_step > 0) {
                for (std::size_t i = 0; i < header_cloud.fields.size(); ++i) {
                    unsigned long fs = typeSize(header_cloud.fields[i].datatype);
                    unsigned long cnt = header_cloud.fields[i].count;
                    if (cnt == 0)
                        cnt = 1;
                    unsigned long end =
                        (unsigned long)header_cloud.fields[i].offset + fs * cnt;
                    if (fs != 0 && end > header_cloud.point_step) {
                        fprintf(stderr,
                                "[oracle:H9-offset] field %zu offset+size=%lu > point_step=%lu\n",
                                i, end, (unsigned long)header_cloud.point_step);
                        std::abort();
                    }
                }
            }
        }
    }

    // ---------------------------------------------------------------
    // ANCHOR: reproduce the original route into PLYReader::read so the
    // recorded PoC still triggers and the fuzzer stays on target. On a
    // fixed build this runs after the new-route exploration above.
    // ---------------------------------------------------------------
    {
        pcl::PCLPointCloud2 cloud_blob;
        pcl::PLYReader reader;
        reader.read(path, cloud_blob);
    }

    unlink(filename);
    return 0;
}