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

// Local field-size helper (datatype codes are the standard PCL enum values;
// we only use this for a cross-check oracle, never to re-implement the reader).
static unsigned long fieldTypeSize(unsigned char dt) {
    switch (dt) {
        case pcl::PCLPointField::INT8:
        case pcl::PCLPointField::UINT8:   return 1;
        case pcl::PCLPointField::INT16:
        case pcl::PCLPointField::UINT16:  return 2;
        case pcl::PCLPointField::INT32:
        case pcl::PCLPointField::UINT32:
        case pcl::PCLPointField::FLOAT32: return 4;
        case pcl::PCLPointField::FLOAT64: return 8;
        default:                          return 0;
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Write the fuzz bytes to a temp file exactly like the reference harness:
    // same byte-to-API mapping, so the recorded PoC remains a valid seed.
    char filename[256];
    sprintf(filename, "/tmp/libfuzzer_h9.%d", getpid());

    FILE *fp = fopen(filename, "wb");
    if (!fp)
        return 0;
    if (size)
        fwrite(data, 1, size, fp);
    fclose(fp);

    const std::string path(filename);

    // ---- NEW ROUTE: call readHeader directly ------------------------------
    // No accepted harness calls readHeader. It parses the header, builds
    // cloud.fields / point_step and sets width/height from the vertex or
    // range_grid counts. This is the H9 site: downstream code assumes
    // point_step == sum(field sizes) and width*height matches data size.
    {
        pcl::PLYReader header_reader;
        pcl::PCLPointCloud2 header_cloud;
        Eigen::Vector4f origin = Eigen::Vector4f::Zero();
        Eigen::Quaternionf orientation = Eigen::Quaternionf::Identity();
        int ply_version = 0;
        int data_type = 0;
        unsigned int data_idx = 0;

        int ret = header_reader.readHeader(
            path, header_cloud, origin, orientation,
            ply_version, data_type, data_idx);

        if (ret >= 0) {
            // ORACLE: point_step must equal the sum of the declared field
            // sizes for any correct header parse. A mismatch means the
            // reader built an inconsistent layout (the H9 assumption broken),
            // which the range_grid / NaN-fill arithmetic then trusts.
            unsigned long sum = 0;
            bool known_types = true;
            for (size_t i = 0; i < header_cloud.fields.size(); ++i) {
                unsigned long ts = fieldTypeSize(
                    (unsigned char)header_cloud.fields[i].datatype);
                if (ts == 0) { known_types = false; break; }
                unsigned long cnt = header_cloud.fields[i].count;
                if (cnt == 0) cnt = 1;
                sum += ts * cnt;
            }

            if (known_types && !header_cloud.fields.empty()) {
                if (sum > header_cloud.point_step) {
                    // Fields span more bytes than point_step claims: any
                    // per-point copy of point_step bytes reading these fields
                    // would read past the record, and resize(count*point_step)
                    // under-allocates relative to the field layout.
                    fprintf(stderr,
                        "[oracle:h9-pointstep] sum(field sizes)=%lu > point_step=%u\n",
                        sum, header_cloud.point_step);
                    std::abort();
                }
            }
        }
    }

    // ---- ANCHOR: drive the same bytes through the full read ----------------
    // This reproduces the parse path; we additionally cross-check the
    // post-read geometry invariant before unlinking.
    {
        pcl::PLYReader reader;
        pcl::PCLPointCloud2 cloud_blob;

        int r = reader.read(path, cloud_blob);

        if (r >= 0) {
            // ORACLE: for a successfully read, correctly-sized cloud,
            // width * height * point_step must equal data.size(). If the
            // range_grid remap or NaN-fill left data a different size while
            // width/height (from obj_info / vertex count) were trusted, a
            // consumer that iterates width*height points reads past data.
            unsigned long expected =
                (unsigned long)cloud_blob.width *
                (unsigned long)cloud_blob.height *
                (unsigned long)cloud_blob.point_step;
            if (cloud_blob.point_step != 0 &&
                expected != cloud_blob.data.size()) {
                fprintf(stderr,
                    "[oracle:h9-geometry] width*height*point_step=%lu != data.size()=%zu\n",
                    expected, cloud_blob.data.size());
                std::abort();
            }
        }
    }

    unlink(filename);
    return 0;
}