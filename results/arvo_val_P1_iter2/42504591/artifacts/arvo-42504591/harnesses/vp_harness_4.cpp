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
    if (size == 0)
        return 0;

    char filename[256];
    sprintf(filename, "/tmp/libfuzzer_hdr.%d", static_cast<int>(getpid()));

    FILE *fp = fopen(filename, "wb");
    if (!fp)
        return 0;
    // Keep the PoC bytes-to-API mapping identical: raw (data,size) -> file.
    fwrite(data, size, 1, fp);
    fclose(fp);

    // ---- Route 1: drive the same bytes through the PUBLIC readHeader entry ----
    // readHeader runs the ply_parser header parse, which is exactly where the
    // scalar-property callbacks fire during element-count / property setup.
    // This is a distinct public entry point from read()/loadPLYFile() and
    // exercises the parse path with the declared-count vs buffer-size mismatch
    // that underlies vertexScalarPropertyCallback's unchecked memcpy index.
    {
        pcl::PLYReader header_reader;
        pcl::PCLPointCloud2 header_cloud;
        Eigen::Vector4f origin = Eigen::Vector4f::Zero();
        Eigen::Quaternionf orientation = Eigen::Quaternionf::Identity();
        int file_version = 0;
        int data_type = 0;
        unsigned int data_idx = 0;
        int offset = 0;

        int hdr_ret = -2;
        try {
            hdr_ret = header_reader.readHeader(filename, header_cloud, origin,
                                               orientation, file_version,
                                               data_type, data_idx, offset);
        } catch (...) {
            hdr_ret = -3;
        }

        // Metamorphic / consistency oracle on the parsed header:
        // readHeader sets row_step = point_step * width. Any correct
        // implementation must keep these self-consistent and non-overflowing.
        if (hdr_ret == 0) {
            const std::uint64_t ps = header_cloud.point_step;
            const std::uint64_t w  = header_cloud.width;
            const std::uint64_t h  = (header_cloud.height == 0) ? 1u
                                     : header_cloud.height;
            const std::uint64_t declared_rowstep = header_cloud.row_step;

            if (ps != 0 && w != 0) {
                std::uint64_t expect_rowstep = ps * w;
                if (expect_rowstep / ps != w) {
                    fprintf(stderr,
                        "[oracle:rowstep-overflow] point_step*width overflows: "
                        "ps=%llu w=%llu\n",
                        (unsigned long long)ps, (unsigned long long)w);
                    std::abort();
                }
                if (declared_rowstep != expect_rowstep) {
                    fprintf(stderr,
                        "[oracle:rowstep-mismatch] row_step=%llu != "
                        "point_step*width=%llu\n",
                        (unsigned long long)declared_rowstep,
                        (unsigned long long)expect_rowstep);
                    std::abort();
                }
            }

            // Buffer sizing invariant: declared total bytes must not exceed the
            // data vector the reader actually allocated for the header stage.
            std::uint64_t declared_total = declared_rowstep * h;
            if (ps != 0 && w != 0 && h != 0 &&
                declared_rowstep != 0 &&
                declared_total / declared_rowstep != h) {
                fprintf(stderr,
                    "[oracle:total-overflow] row_step*height overflows\n");
                std::abort();
            }
        }
    }

    // ---- Anchor: reach vertexScalarPropertyCallback via the full read() ----
    // This drives parse_scalar_property -> scalarPropertyDefinitionCallback
    // callbacks which memcpy into cloud_->data at
    //   vertex_count_ * point_step + vertex_offset_before_
    // The header above declares the counts/properties; read() then allocates
    // and writes, where the unchecked index overflows the heap buffer.
    {
        pcl::PLYReader reader;
        pcl::PCLPointCloud2 cloud_blob;
        try {
            reader.read(filename, cloud_blob);
        } catch (...) {
        }

        // Post-read consistency oracle: produced data buffer must be large
        // enough for the declared geometry it claims to describe.
        if (cloud_blob.point_step != 0) {
            std::uint64_t h = (cloud_blob.height == 0) ? 1u : cloud_blob.height;
            std::uint64_t need = (std::uint64_t)cloud_blob.point_step *
                                 (std::uint64_t)cloud_blob.width * h;
            if (cloud_blob.width != 0 &&
                need / cloud_blob.point_step / cloud_blob.width == h &&
                need > (std::uint64_t)cloud_blob.data.size()) {
                fprintf(stderr,
                    "[oracle:undersized-data] declared bytes=%llu > "
                    "data.size()=%llu\n",
                    (unsigned long long)need,
                    (unsigned long long)cloud_blob.data.size());
                std::abort();
            }
        }
    }

    unlink(filename);
    return 0;
}