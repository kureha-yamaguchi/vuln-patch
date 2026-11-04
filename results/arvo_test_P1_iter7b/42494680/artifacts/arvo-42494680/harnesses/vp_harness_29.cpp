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

// Map a PCLPointCloud2 field datatype enum to its element size in bytes.
static unsigned long fieldTypeSize(int dt) {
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
    // Keep the reference harness's exact byte-to-API mapping: write the raw
    // fuzz bytes verbatim to a file and feed that path to the reader.
    char filename[256];
    sprintf(filename, "/tmp/libfuzzer_hdr.%d", getpid());

    FILE *fp = fopen(filename, "wb");
    if (!fp)
        return 0;
    if (size)
        fwrite(data, size, 1, fp);
    fclose(fp);

    const std::string path(filename);

    // ---- NEW ROUTE: drive the PoC bytes through PLYReader::readHeader, a
    // public entry point no accepted harness calls, BEFORE the anchored read. ----
    {
        pcl::PLYReader header_reader;
        pcl::PCLPointCloud2 header_cloud;
        Eigen::Vector4f origin = Eigen::Vector4f::Zero();
        Eigen::Quaternionf orientation = Eigen::Quaternionf::Identity();
        int ply_version = 0;
        int data_type = 0;
        unsigned int data_idx = 0;

        int res = header_reader.readHeader(path, header_cloud, origin, orientation,
                                           ply_version, data_type, data_idx);

        // Only validate the header model the library accepted.
        if (res >= 0) {
            // ----- ORACLE: a correct header model must be internally consistent. -----
            // Relation true of any correct implementation:
            //   point_step >= sum over fields of (count * elementSize), and
            //   each field's (offset + count*elementSize) <= point_step.
            unsigned long point_step = (unsigned long)header_cloud.point_step;
            unsigned long summed = 0;
            bool all_known = true;

            for (size_t i = 0; i < header_cloud.fields.size(); ++i) {
                unsigned long esz = fieldTypeSize(header_cloud.fields[i].datatype);
                if (esz == 0) { all_known = false; break; }
                unsigned long cnt = (unsigned long)header_cloud.fields[i].count;
                if (cnt == 0) cnt = 1;
                unsigned long span = cnt * esz;
                unsigned long off = (unsigned long)header_cloud.fields[i].offset;

                // Each field must fit inside one point record.
                if (point_step != 0 && off + span > point_step) {
                    fprintf(stderr,
                            "[oracle:field-exceeds-point-step] field %zu offset=%lu span=%lu point_step=%lu\n",
                            i, off, span, point_step);
                    std::abort();
                }
                summed += span;
            }

            if (all_known && !header_cloud.fields.empty() && point_step != 0) {
                if (summed > point_step) {
                    fprintf(stderr,
                            "[oracle:fields-sum-exceeds-point-step] summed=%lu point_step=%lu\n",
                            summed, point_step);
                    std::abort();
                }
            }
        }
    }

    // ---- ANCHOR: reproduce the original reachable site with the PoC bytes. ----
    // Full read builds cloud_->data from the vertex element and remaps it with
    // the range_grid. If the header model above was consistent but the data
    // produced here contradicts width*height*point_step, that too is a bug.
    {
        pcl::PLYReader reader;
        pcl::PCLPointCloud2 cloud_blob;

        int rres = reader.read(path, cloud_blob);

        if (rres >= 0) {
            // ----- ORACLE: after a successful read the stored data must hold at
            // least width*height*point_step bytes (what downstream consumers,
            // e.g. fromPCLPointCloud2, assume). -----
            unsigned long need =
                (unsigned long)cloud_blob.width *
                (unsigned long)cloud_blob.height *
                (unsigned long)cloud_blob.point_step;
            if (need != 0 && cloud_blob.data.size() < need) {
                fprintf(stderr,
                        "[oracle:data-smaller-than-wxh] data=%zu need=%lu "
                        "(width=%u height=%u point_step=%u)\n",
                        cloud_blob.data.size(), need,
                        cloud_blob.width, cloud_blob.height, cloud_blob.point_step);
                std::abort();
            }

            // Drive the (now-validated) blob through a consumer that trusts
            // width/height/point_step, exercising the downstream assumption.
            if (need != 0 && cloud_blob.data.size() >= need) {
                pcl::PointCloud<pcl::PointXYZ> xyz;
                pcl::fromPCLPointCloud2(cloud_blob, xyz);
            }
        }
    }

    unlink(filename);
    return 0;
}