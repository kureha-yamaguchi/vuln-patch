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

    // Keep the reference harness's bytes->API mapping: write (data,size)
    // verbatim to a temp file and hand the file path to the PLY reader.
    char filename[256];
    sprintf(filename, "/tmp/libfuzzer_hdr.%d", static_cast<int>(getpid()));

    FILE *fp = fopen(filename, "wb");
    if (!fp)
        return 0;
    fwrite(data, 1, size, fp);
    fclose(fp);

    // ----------------------------------------------------------------
    // Route 1 (NEW): readHeader public entry point.
    // This is the uncovered crash-frame function pcl::PLYReader::readHeader.
    // It walks the whole ply_parser::parse -> parse_scalar_property ->
    // vertexScalarPropertyCallback chain (the anchored crash site) via a
    // different public API than reader.read(name, cloud).
    // ----------------------------------------------------------------
    {
        pcl::PCLPointCloud2 cloud;
        pcl::PLYReader reader;
        Eigen::Vector4f origin = Eigen::Vector4f::Zero();
        Eigen::Quaternionf orientation = Eigen::Quaternionf::Identity();
        int ply_version = 0;
        int data_type = 0;
        unsigned int data_idx = 0;

        int ret = reader.readHeader(filename, cloud, origin, orientation,
                                    ply_version, data_type, data_idx);

        // Metamorphic / consistency oracle: on a successful header parse the
        // reader has already filled cloud.data during the (mis)parse. The
        // overflow root cause is writing vertex_count_ * point_step +
        // offset beyond cloud.data.size(). Any correct implementation must
        // keep the reported geometry consistent with the buffer it produced.
        if (ret >= 0) {
            const std::size_t have = cloud.data.size();
            // point_step * width*height is the minimum the geometry claims.
            // Use 64-bit math to avoid wraparound masking the check.
            const std::uint64_t pstep = static_cast<std::uint64_t>(cloud.point_step);
            const std::uint64_t w = static_cast<std::uint64_t>(cloud.width);
            const std::uint64_t h = static_cast<std::uint64_t>(cloud.height);
            const std::uint64_t claimed = pstep * w * h;

            // row_step must equal point_step * width for a well-formed cloud.
            const std::uint64_t row_step = static_cast<std::uint64_t>(cloud.row_step);
            if (w != 0 && pstep != 0) {
                if (row_step != pstep * w) {
                    fprintf(stderr,
                            "[oracle:row_step] row_step=%llu != point_step*width=%llu\n",
                            static_cast<unsigned long long>(row_step),
                            static_cast<unsigned long long>(pstep * w));
                    std::abort();
                }
            }

            // If the geometry claims more bytes than the data buffer holds,
            // the parser populated an inconsistent cloud: the same mismatch
            // that lets vertexScalarPropertyCallback memcpy past the end.
            if (claimed != 0 && claimed > have) {
                fprintf(stderr,
                        "[oracle:geometry] claimed bytes=%llu > data.size()=%llu "
                        "(width=%llu height=%llu point_step=%llu)\n",
                        static_cast<unsigned long long>(claimed),
                        static_cast<unsigned long long>(have),
                        static_cast<unsigned long long>(w),
                        static_cast<unsigned long long>(h),
                        static_cast<unsigned long long>(pstep));
                std::abort();
            }
        }
    }

    // ----------------------------------------------------------------
    // Route 2 (NEW): typed read<PointT> template entry point.
    // Drives the same parse region, then performs conversion to a typed
    // cloud -- a different downstream code path than the PCLPointCloud2
    // generic read used by the accepted harness.
    // ----------------------------------------------------------------
    {
        pcl::PLYReader reader2;
        pcl::PointCloud<pcl::PointXYZ> typed_cloud;
        // read() returns <0 on failure; we don't inspect, we only want the
        // parse + fill region exercised along this template instantiation.
        reader2.read(filename, typed_cloud);
    }

    unlink(filename);
    return 0;
}