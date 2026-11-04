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

#include <Eigen/Geometry>

// Return the byte size of a PCLPointCloud2 field datatype.
static unsigned long fieldTypeSize(unsigned char dt) {
    switch (dt) {
        case pcl::PCLPointField::INT8:
        case pcl::PCLPointField::UINT8:
            return 1UL;
        case pcl::PCLPointField::INT16:
        case pcl::PCLPointField::UINT16:
            return 2UL;
        case pcl::PCLPointField::INT32:
        case pcl::PCLPointField::UINT32:
        case pcl::PCLPointField::FLOAT32:
            return 4UL;
        case pcl::PCLPointField::FLOAT64:
            return 8UL;
        default:
            return 0UL;
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    // Write the fuzz bytes to a temp file exactly as the reference harness does
    // (same byte-to-API mapping; the recorded PoC remains a valid seed).
    char filename[256];
    sprintf(filename, "/tmp/libfuzzer_hdr.%d", (int)getpid());
    FILE *fp = fopen(filename, "wb");
    if (!fp)
        return 0;
    fwrite(data, size, 1, fp);
    fclose(fp);

    pcl::PLYReader reader;

    // ---- NEW ROUTE: readHeader (not called by any accepted harness) ----
    pcl::PCLPointCloud2 header_cloud;
    Eigen::Vector4f origin = Eigen::Vector4f::Zero();
    Eigen::Quaternionf orientation = Eigen::Quaternionf::Identity();
    int ply_version = 0;
    int data_type = 0;
    unsigned int data_idx = 0;

    int hdr_ret = -1;
    try {
        // Signature: readHeader (file_name, cloud, origin, orientation,
        //                        ply_version, data_type, data_idx, offset)
        hdr_ret = reader.readHeader(filename, header_cloud, origin, orientation,
                                    ply_version, data_type, data_idx);
    } catch (...) {
        hdr_ret = -1;
    }

    if (hdr_ret >= 0) {
        // ---- ORACLE: header self-consistency invariants that any correct
        // implementation must satisfy. These are relations no sanitizer checks;
        // they catch a fix that merely suppresses the OOB symptom while leaving
        // point_step / width / height inconsistent with the field layout. ----

        // (1) point_step must be >= the sum of (field_size * field_count) over
        //     all declared fields; a point_step smaller than the data it must
        //     hold means downstream per-point memcpy/indexing is mis-sized.
        unsigned long sum_fields = 0;
        bool have_unknown = false;
        for (std::size_t i = 0; i < header_cloud.fields.size(); ++i) {
            unsigned long ts = fieldTypeSize(header_cloud.fields[i].datatype);
            if (ts == 0UL) { have_unknown = true; break; }
            unsigned long cnt = header_cloud.fields[i].count;
            if (cnt == 0UL) cnt = 1UL;
            // field must fit inside point_step at its stated offset
            unsigned long field_end =
                (unsigned long)header_cloud.fields[i].offset + ts * cnt;
            if (header_cloud.point_step != 0 &&
                field_end > (unsigned long)header_cloud.point_step) {
                fprintf(stderr,
                        "[oracle:H9-field-past-pointstep] field %zu ends at %lu "
                        "> point_step %u\n",
                        i, field_end, header_cloud.point_step);
                std::abort();
            }
            sum_fields += ts * cnt;
        }

        if (!have_unknown && header_cloud.point_step != 0 &&
            !header_cloud.fields.empty()) {
            if (sum_fields > (unsigned long)header_cloud.point_step) {
                fprintf(stderr,
                        "[oracle:H9-sumfields-gt-pointstep] sum %lu > "
                        "point_step %u\n",
                        sum_fields, header_cloud.point_step);
                std::abort();
            }
        }

        // (2) row_step must equal width * point_step for a well-formed header.
        if (header_cloud.point_step != 0 && header_cloud.width != 0) {
            unsigned long expect_row =
                (unsigned long)header_cloud.width *
                (unsigned long)header_cloud.point_step;
            if (header_cloud.row_step != 0 &&
                (unsigned long)header_cloud.row_step != expect_row) {
                fprintf(stderr,
                        "[oracle:H9-rowstep] row_step %u != width*point_step "
                        "%lu\n",
                        header_cloud.row_step, expect_row);
                std::abort();
            }
        }
    }

    // ---- Now drive the SAME file through the full read() to reach the
    // range_grid post-processing region. On the fixed build the oracle above
    // (and this read) run to completion and the fuzzer explores onward. ----
    pcl::PCLPointCloud2 cloud_blob;
    try {
        reader.read(filename, cloud_blob);
    } catch (...) {
    }

    // (3) Post-read invariant: the data buffer must be large enough to hold
    //     width*height points of point_step bytes each. A range_grid remap that
    //     leaves data undersized relative to the organized dimensions is a
    //     silent corruption a bounds-only fix can miss.
    if (cloud_blob.point_step != 0) {
        unsigned long need =
            (unsigned long)cloud_blob.width *
            (unsigned long)cloud_blob.height *
            (unsigned long)cloud_blob.point_step;
        if (need != 0 && cloud_blob.data.size() < need) {
            fprintf(stderr,
                    "[oracle:H9-data-undersized] data.size()=%zu < "
                    "width*height*point_step=%lu\n",
                    cloud_blob.data.size(), need);
            std::abort();
        }
    }

    unlink(filename);
    return 0;
}