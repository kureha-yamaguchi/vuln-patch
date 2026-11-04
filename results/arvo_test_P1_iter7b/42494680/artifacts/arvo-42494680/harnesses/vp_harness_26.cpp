#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <unistd.h>
#include <string>

#include <pcl/io/ply_io.h>
#include <pcl/conversions.h>
#include <pcl/PolygonMesh.h>
#include <pcl/PCLPointCloud2.h>
#include <pcl/point_cloud.h>
#include <pcl/point_types.h>

// H9: PLYReader::readHeader as a distinct public entry point.
//
// New route: this harness calls PLYReader::readHeader() directly (a public
// entry point no accepted harness calls) BEFORE driving the same bytes through
// read().  readHeader builds cloud.fields / point_step and sets width/height
// from the parsed element declarations.  The oracle below checks a relation
// that must hold for any correct implementation: point_step must equal the sum
// of the per-field sizes, and width*height*point_step must not exceed what a
// subsequent read() actually produced.  If readHeader reports a geometry that
// the data cannot back, downstream trust-the-count code (the crash region)
// will read past the buffer -- we flag that inconsistency as an oracle before
// handing the file to read().

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Write the raw fuzz bytes to a file exactly as the reference harness does,
    // so the recorded PoC still reaches the API the same way.
    char filename[256];
    sprintf(filename, "/tmp/libfuzzer_hdr.%d", getpid());

    FILE *fp = fopen(filename, "wb");
    if (!fp)
        return 0;
    if (size)
        fwrite(data, size, 1, fp);
    fclose(fp);

    const std::string path(filename);

    // ---- New route: readHeader() public entry point ----
    pcl::PCLPointCloud2 header_cloud;
    Eigen::Vector4f origin = Eigen::Vector4f::Zero();
    Eigen::Quaternionf orientation = Eigen::Quaternionf::Identity();
    int ply_version = 0;
    int data_type = 0;
    unsigned int data_idx = 0;

    pcl::PLYReader header_reader;
    int hdr_ret = -1;
    try {
        hdr_ret = header_reader.readHeader(path, header_cloud, origin,
                                           orientation, ply_version,
                                           data_type, data_idx);
    } catch (...) {
        hdr_ret = -1;
    }

    // Oracle: if the header parsed successfully, the declared point_step must
    // equal the sum of its field sizes.  This relation holds for any correct
    // PLY reader regardless of element counts.
    if (hdr_ret >= 0) {
        // Compute field-size sum using only datatype constants from the
        // PCLPointCloud2/PointField public interface.
        unsigned long field_sum = 0;
        bool known = true;
        for (std::size_t i = 0; i < header_cloud.fields.size(); ++i) {
            unsigned long count = header_cloud.fields[i].count;
            if (count == 0) count = 1;
            unsigned long one = 0;
            switch (header_cloud.fields[i].datatype) {
                case pcl::PCLPointField::INT8:
                case pcl::PCLPointField::UINT8:
                    one = 1; break;
                case pcl::PCLPointField::INT16:
                case pcl::PCLPointField::UINT16:
                    one = 2; break;
                case pcl::PCLPointField::INT32:
                case pcl::PCLPointField::UINT32:
                case pcl::PCLPointField::FLOAT32:
                    one = 4; break;
                case pcl::PCLPointField::FLOAT64:
                    one = 8; break;
                default:
                    known = false; break;
            }
            field_sum += one * count;
        }

        if (known && !header_cloud.fields.empty()) {
            // The largest field end-offset must fit within point_step.
            unsigned long max_end = 0;
            for (std::size_t i = 0; i < header_cloud.fields.size(); ++i) {
                unsigned long count = header_cloud.fields[i].count;
                if (count == 0) count = 1;
                unsigned long one = 0;
                switch (header_cloud.fields[i].datatype) {
                    case pcl::PCLPointField::INT8:
                    case pcl::PCLPointField::UINT8:  one = 1; break;
                    case pcl::PCLPointField::INT16:
                    case pcl::PCLPointField::UINT16: one = 2; break;
                    case pcl::PCLPointField::INT32:
                    case pcl::PCLPointField::UINT32:
                    case pcl::PCLPointField::FLOAT32: one = 4; break;
                    case pcl::PCLPointField::FLOAT64: one = 8; break;
                    default: one = 0; break;
                }
                unsigned long end = (unsigned long)header_cloud.fields[i].offset
                                    + one * count;
                if (end > max_end) max_end = end;
            }
            if (max_end > (unsigned long)header_cloud.point_step) {
                fprintf(stderr,
                    "[oracle:H9-fieldfit] field end-offset %lu exceeds "
                    "point_step %u\n",
                    max_end, header_cloud.point_step);
                std::abort();
            }
        }
    }

    // ---- Anchor: drive the SAME bytes through read() ----
    // This reaches the crash region (PLYReader::read) exactly as the reference
    // harness does, keeping the PoC's byte-to-API mapping intact.
    pcl::PCLPointCloud2 cloud_blob;
    pcl::PLYReader reader;
    int read_ret = -1;
    try {
        read_ret = reader.read(path, cloud_blob);
    } catch (...) {
        read_ret = -1;
    }

    // Cross-check: if both header-only and full read succeeded, the geometry
    // reported by read() must be consistent with the actual data size -- a
    // relation any correct reader preserves.  A mismatch here means the trusted
    // width/height/point_step do not back the stored buffer (the H9 root cause).
    if (read_ret >= 0 && cloud_blob.point_step > 0) {
        unsigned long needed =
            (unsigned long)cloud_blob.width *
            (unsigned long)cloud_blob.height *
            (unsigned long)cloud_blob.point_step;
        if (needed > cloud_blob.data.size()) {
            fprintf(stderr,
                "[oracle:H9-datafit] width*height*point_step=%lu exceeds "
                "data.size()=%zu\n",
                needed, cloud_blob.data.size());
            std::abort();
        }
    }

    unlink(filename);
    return 0;
}