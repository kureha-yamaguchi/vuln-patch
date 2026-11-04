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

// Compute the field size for a PCLPointCloud2 datatype without relying on any
// pcl helper whose exact name/namespace is uncertain. These datatype codes are
// the stable public sensor_msgs-style PointField constants.
static unsigned long datatypeSize(int dt) {
    switch (dt) {
        case 1: /* INT8    */ return 1;
        case 2: /* UINT8   */ return 1;
        case 3: /* INT16   */ return 2;
        case 4: /* UINT16  */ return 2;
        case 5: /* INT32   */ return 4;
        case 6: /* UINT32  */ return 4;
        case 7: /* FLOAT32 */ return 4;
        case 8: /* FLOAT64 */ return 8;
        default: return 0;
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Keep the reference harness's byte-to-API mapping exactly: write the raw
    // fuzz bytes to a file and hand that path to the PLY API unchanged.
    char filename[256];
    sprintf(filename, "/tmp/libfuzzer_hdr.%d", getpid());

    FILE *fp = fopen(filename, "wb");
    if (!fp)
        return 0;
    if (size)
        fwrite(data, size, 1, fp);
    fclose(fp);

    // ---- NEW ROUTE: PLYReader::readHeader (not called by any accepted harness) ----
    pcl::PLYReader reader;
    pcl::PCLPointCloud2 header_cloud;
    Eigen::Vector4f origin = Eigen::Vector4f::Zero();
    Eigen::Quaternionf orientation = Eigen::Quaternionf::Identity();
    int ply_version = 0;
    int data_type = 0;
    unsigned int data_idx = 0;

    int hdr_ret = reader.readHeader(filename, header_cloud, origin, orientation,
                                    ply_version, data_type, data_idx);

    // ---- ORACLE: cross-check header-derived invariants the read() path trusts ----
    // read()'s range_grid/vertex post-processing assumes:
    //   (1) point_step == sum of field sizes (fields are tightly described), and
    //   (2) width*height*point_step is a sane description of the vertex block.
    // readHeader builds exactly these fields/point_step/width/height from the
    // file. If the header advertises a point_step that is SMALLER than what its
    // own fields require, then read() will later index/memcpy past data sized by
    // this stride -> the precise precondition behind the reported overflow.
    if (hdr_ret >= 0) {
        const unsigned long point_step = (unsigned long)header_cloud.point_step;

        // Largest field extent (offset + size) that the header itself declares.
        unsigned long max_extent = 0;
        bool have_fields = !header_cloud.fields.empty();
        for (size_t i = 0; i < header_cloud.fields.size(); ++i) {
            unsigned long fsz = datatypeSize(header_cloud.fields[i].datatype);
            unsigned long cnt = (unsigned long)header_cloud.fields[i].count;
            if (cnt == 0) cnt = 1;
            unsigned long extent =
                (unsigned long)header_cloud.fields[i].offset + fsz * cnt;
            if (extent > max_extent)
                max_extent = extent;
        }

        // Invariant any correct PLY header must satisfy: the per-point stride
        // must be at least large enough to hold every field it declares.
        if (have_fields && point_step != 0 && max_extent > point_step) {
            fprintf(stderr,
                    "[oracle:h9-stride] point_step=%lu < max field extent=%lu "
                    "(fields=%zu) -- read() would memcpy/index past vertex block\n",
                    point_step, max_extent, header_cloud.fields.size());
            std::abort();
        }

        // Invariant: when a non-empty vertex block is described, data.size()
        // (filled by the vertex callbacks during the actual parse) must be a
        // whole multiple of point_step. A mismatch means the vertex count the
        // header set width/height from does not agree with the stride the same
        // header set -- the inconsistency H9 is about.
        // (We only check after a full read below.)

        // ---- Drive the SAME header through a full read on the OTHER overload
        // ----  (templated loadPLYFile -> fromPCLPointCloud2), a path that
        //      consumes width/height/point_step the header just produced. ----
        pcl::PointCloud<pcl::PointXYZ> xyz;
        pcl::io::loadPLYFile(filename, xyz);

        pcl::PointCloud<pcl::PointXYZRGB> xyzrgb;
        pcl::io::loadPLYFile(filename, xyzrgb);
    }

    // ---- ANCHOR: finally drive the PoC bytes into the crashing read() path,
    //      same mapping as the reference harness, so the recorded PoC still
    //      reaches the vulnerable site if the oracle above did not fire. ----
    {
        pcl::PCLPointCloud2 cloud_blob;
        pcl::PLYReader reader2;
        reader2.read(filename, cloud_blob);

        // Post-read invariant: for a described point layout, the produced data
        // buffer must be an exact multiple of point_step. read()'s range_grid
        // remap resizes data to width*height*point_step and memcpy's by stride;
        // a leftover remainder signals the stride/count disagreement H9 targets.
        const unsigned long ps = (unsigned long)cloud_blob.point_step;
        if (ps != 0 && (cloud_blob.data.size() % ps) != 0) {
            fprintf(stderr,
                    "[oracle:h9-remainder] data.size()=%zu not a multiple of "
                    "point_step=%lu after read()\n",
                    cloud_blob.data.size(), ps);
            std::abort();
        }
    }

    unlink(filename);
    return 0;
}