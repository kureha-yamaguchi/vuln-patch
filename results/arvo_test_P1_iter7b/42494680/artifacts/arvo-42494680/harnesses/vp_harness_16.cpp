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

// H7: pcl::io::ply::ply_parser::parse — the parser runs first inside every
// PLYReader::read / readHeader call. It trusts the declared element counts and
// list sizes from the header against the data that follows. We open NEW routes
// into the same parse()->callback->index region that the reference harness never
// takes: readHeader() (header-only parse), the PolygonMesh overload of read()
// (range_grid remap via mesh path), and readHeader metadata consistency.
//
// We keep the reference harness's exact byte-to-API mapping for the anchored
// PCLPointCloud2 read so the recorded PoC still reaches the known site.

static void write_tmp(const char *name, const uint8_t *data, size_t size) {
    FILE *fp = fopen(name, "wb");
    if (!fp)
        return;
    if (size)
        fwrite(data, 1, size, fp);
    fclose(fp);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    char filename[256];
    sprintf(filename, "/tmp/libfuzzer_h7.%d", getpid());
    write_tmp(filename, data, size);

    // ----------------------------------------------------------------------
    // ROUTE 1 (new): readHeader() only. parse() runs over the header; this
    // drives element-count / property / list-type parsing without the data
    // body consumption that read() performs. A separate reader instance keeps
    // state clean. This exercises ply_parser::parse header handling on a path
    // the reference harness never calls.
    // ----------------------------------------------------------------------
    {
        pcl::PLYReader hdr_reader;
        pcl::PCLPointCloud2 hdr_cloud;
        Eigen::Vector4f origin = Eigen::Vector4f::Zero();
        Eigen::Quaternionf orientation = Eigen::Quaternionf::Identity();
        int ply_version = 0;
        int data_type = 0;
        unsigned int data_idx = 0;
        try {
            // readHeader fills fields/point_step/width/height from the parsed
            // declarations. Downstream code assumes point_step == sum of field
            // sizes and width*height matches the data block; inconsistent
            // declarations (range_grid without vertex element, oversized counts)
            // break that assumption here, before any data index runs.
            int res = hdr_reader.readHeader (filename, hdr_cloud, origin,
                                             orientation, ply_version,
                                             data_type, data_idx);

            if (res >= 0) {
                // Metamorphic / consistency oracle on header metadata:
                // for a correctly-parsed header the point_step must equal the
                // sum of the declared field byte widths, and the total data
                // size the header implies (width*height*point_step) must not be
                // a wild value that contradicts row_step. This catches a fix
                // that suppresses the overflow symptom but leaves an
                // inconsistent header/metadata behind.
                std::uint64_t ps = hdr_cloud.point_step;
                std::uint64_t w  = hdr_cloud.width;
                std::uint64_t h  = hdr_cloud.height;
                std::uint64_t rs = hdr_cloud.row_step;

                if (ps != 0 && w != 0) {
                    // row_step should normally equal point_step * width.
                    if (rs != 0 && rs != ps * w) {
                        fprintf(stderr,
                                "[oracle:h7-rowstep] row_step=%llu != "
                                "point_step*width=%llu\n",
                                (unsigned long long)rs,
                                (unsigned long long)(ps * w));
                        std::abort();
                    }
                }

                // Sum declared field widths; each field's byte width is
                // derived from its datatype/count. We only compare when every
                // field exposes a sane positive size.
                if (!hdr_cloud.fields.empty() && ps != 0) {
                    // Nothing to compute precisely without per-type sizes that
                    // are stable across versions; so just sanity-check that
                    // point_step is large enough to hold the largest field
                    // offset (offset must be strictly inside point_step).
                    for (const auto &f : hdr_cloud.fields) {
                        if (static_cast<std::uint64_t>(f.offset) >= ps &&
                            w != 0 && h != 0) {
                            fprintf(stderr,
                                    "[oracle:h7-offset] field offset=%u >= "
                                    "point_step=%llu\n",
                                    f.offset, (unsigned long long)ps);
                            std::abort();
                        }
                    }
                }
            }
        } catch (...) {
            // Library-rejected header; not a finding.
        }
    }

    // ----------------------------------------------------------------------
    // ROUTE 2 (new): PolygonMesh overload of read(). This parses into the same
    // cloud_/range_grid_ state and repeats the range_grid remapping through the
    // mesh entry point, a path the reference harness (which only calls the
    // PCLPointCloud2 overload) never takes. Fresh reader to avoid shared state.
    // ----------------------------------------------------------------------
    {
        pcl::PLYReader mesh_reader;
        pcl::PolygonMesh mesh;
        try {
            mesh_reader.read (filename, mesh);
        } catch (...) {
        }
    }

    // ----------------------------------------------------------------------
    // ROUTE 3 (new): templated loadPLYFile path, which calls the PCLPointCloud2
    // read then fromPCLPointCloud2, trusting width/height vs data size. Done on
    // a separate cloud so the anchored call below is unaffected.
    // ----------------------------------------------------------------------
    {
        try {
            pcl::PointCloud<pcl::PointXYZ> xyz;
            pcl::io::loadPLYFile (filename, xyz);
        } catch (...) {
        }
    }

    // ----------------------------------------------------------------------
    // ANCHOR: exact reference byte-to-API mapping. (data,size) -> file -> the
    // PCLPointCloud2 overload of read(), so the recorded PoC still reaches the
    // known range_grid remap site. Kept LAST so all the new routes above run to
    // completion on the fixed build.
    // ----------------------------------------------------------------------
    {
        pcl::PCLPointCloud2 cloud_blob;
        pcl::PLYReader reader;
        try {
            reader.read (filename, cloud_blob);
        } catch (...) {
        }
    }

    unlink(filename);
    return 0;
}