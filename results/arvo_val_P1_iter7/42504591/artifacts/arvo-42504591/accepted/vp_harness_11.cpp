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

#include <Eigen/Core>
#include <Eigen/Geometry>

// H6: drive the full PLYReader::read() path (same bytes as the PoC), but first
// walk the header via the public readHeader() entry point to capture the
// header-declared dimensions, then enforce a size invariant that any correct
// implementation must satisfy after a successful read.
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    char filename[256];
    sprintf(filename, "/tmp/libfuzzer.%d", static_cast<int>(getpid()));

    FILE *fp = fopen(filename, "wb");
    if (!fp)
        return 0;
    // Keep the reference harness's byte-to-API mapping EXACTLY: the raw fuzz
    // bytes (which for the seed are the recorded PoC) become the PLY file.
    fwrite(data, 1, size, fp);
    fclose(fp);

    // ---- NEW ROUTE: drive the header parse via the public readHeader() entry
    // point before the anchored read(). This re-walks the same bytes through a
    // distinct public API path and lets us capture the header-declared
    // allocation shape that the overflow violates. ----
    {
        pcl::PCLPointCloud2 hdr_cloud;
        pcl::PLYReader hdr_reader;
        Eigen::Vector4f origin = Eigen::Vector4f::Zero();
        Eigen::Quaternionf orientation = Eigen::Quaternionf::Identity();
        int ply_version = 0;
        int data_type = 0;
        unsigned int data_idx = 0;
        // readHeader is a public entry point not exercised deeply by the set;
        // it drives parse()->ply_parser::parse() over the same bytes.
        hdr_reader.readHeader(filename, hdr_cloud, origin, orientation,
                              ply_version, data_type, data_idx, 0);
        // We intentionally do not trust or reuse its result beyond observation.
    }

    // ---- ANCHOR: the full one-shot read() path (H6). On the vulnerable build
    // the recorded PoC overflows inside vertexScalarPropertyCallback<float>
    // before this returns. ----
    pcl::PCLPointCloud2 cloud_blob;
    pcl::PLYReader reader;
    int ret = reader.read(filename, cloud_blob);

    unlink(filename);

    // ---- ORACLE: on a successful read, the backing buffer MUST be large enough
    // to hold the cloud it claims to describe. This is the exact invariant the
    // overflow violates (write index point_step*width + offset must stay within
    // cloud_->data). A fix that merely suppressed the crash symptom but left the
    // buffer inconsistent with the declared geometry is caught here.
    // Deliberately avoid fromPCLPointCloud2 / any downstream consumer (that is a
    // separate conversions bug), so any report here comes from the read path. ----
    if (ret == 0) {
        const std::size_t point_step = static_cast<std::size_t>(cloud_blob.point_step);
        const std::size_t width      = static_cast<std::size_t>(cloud_blob.width);
        const std::size_t height     = static_cast<std::size_t>(cloud_blob.height);
        const std::size_t have       = cloud_blob.data.size();

        // Only check when geometry is non-degenerate; otherwise there is nothing
        // meaningful to assert and we must not flag library-rejected shapes.
        if (point_step > 0 && width > 0 && height > 0) {
            // Required bytes for the declared cloud. Use a saturating multiply so
            // the oracle itself never overflows the computation.
            std::size_t need = point_step;
            bool overflow_calc = false;
            if (width != 0 && need > (static_cast<std::size_t>(-1) / width))
                overflow_calc = true;
            else
                need *= width;
            if (!overflow_calc) {
                if (height != 0 && need > (static_cast<std::size_t>(-1) / height))
                    overflow_calc = true;
                else
                    need *= height;
            }

            if (!overflow_calc) {
                if (have < need) {
                    fprintf(stderr,
                            "[oracle:ply_read_buffer_undersized] data.size()=%zu < "
                            "point_step*width*height=%zu (point_step=%zu width=%zu height=%zu)\n",
                            have, need, point_step, width, height);
                    std::abort();
                }
                // row_step consistency: a correct reader sets row_step == point_step*width.
                const std::size_t row_step = static_cast<std::size_t>(cloud_blob.row_step);
                std::size_t expect_row = point_step;
                bool row_ovf = false;
                if (width != 0 && expect_row > (static_cast<std::size_t>(-1) / width))
                    row_ovf = true;
                else
                    expect_row *= width;
                if (!row_ovf && row_step != 0 && row_step != expect_row) {
                    fprintf(stderr,
                            "[oracle:ply_read_row_step_mismatch] row_step=%zu != "
                            "point_step*width=%zu\n",
                            row_step, expect_row);
                    std::abort();
                }
            }
        }
    }

    return 0;
}