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

    // Write the fuzzed bytes verbatim to a file — same bytes->API mapping as
    // the reference harness so the recorded PoC stays a valid seed.
    char filename[256];
    sprintf(filename, "/tmp/libfuzzer_hdr.%d", getpid());

    FILE *fp = fopen(filename, "wb");
    if (!fp)
        return 0;
    fwrite(data, 1, size, fp);
    fclose(fp);

    // Route in through PLYReader::readHeader directly — a different public
    // entry point than PLYReader::read used by the reference harness.
    // readHeader drives parse() -> ply_parser::parse() -> parse_scalar_property()
    // -> vertexScalarPropertyCallback(), i.e. the exact crash region, but via
    // a call path/signature the accepted harnesses do not exercise.
    pcl::PCLPointCloud2 cloud_blob;
    pcl::PLYReader reader;

    Eigen::Vector4f origin = Eigen::Vector4f::Zero ();
    Eigen::Quaternionf orientation = Eigen::Quaternionf::Identity ();
    int ply_version = 0;
    int data_type = 0;
    unsigned int data_idx = 0;
    int offset = 0;

    int hret = reader.readHeader (filename, cloud_blob, origin, orientation,
                                  ply_version, data_type, data_idx, offset);

    // Metamorphic / invariant oracle: if the header parsed successfully, the
    // amount of point data actually produced must be consistent with the
    // declared geometry. A correct implementation must satisfy
    //   data.size() == row_step * height   (when point_step > 0)
    // and row_step == point_step * width. If parse_scalar_property wrote past
    // the allocated buffer (the root cause) but the symptom was merely
    // suppressed on a fixed build, these relations will disagree even without
    // a sanitizer trap.
    if (hret == 0)
    {
        const std::size_t point_step = cloud_blob.point_step;
        const std::size_t row_step   = cloud_blob.row_step;
        const std::size_t width      = cloud_blob.width;
        const std::size_t height     = cloud_blob.height;
        const std::size_t data_sz    = cloud_blob.data.size ();

        if (point_step > 0)
        {
            // row_step should equal point_step * width.
            if (row_step != point_step * width)
            {
                fprintf(stderr,
                        "[oracle:row_step] row_step=%zu != point_step(%zu)*width(%zu)\n",
                        row_step, point_step, width);
                std::abort();
            }

            // Declared element volume must not exceed the buffer that backs it.
            const std::size_t declared = point_step * width * (height ? height : 1);
            if (declared > data_sz && data_sz != 0)
            {
                fprintf(stderr,
                        "[oracle:capacity] declared bytes=%zu exceed data.size()=%zu "
                        "(point_step=%zu width=%zu height=%zu)\n",
                        declared, data_sz, point_step, width, height);
                std::abort();
            }
        }
    }

    // Having walked the new route and checked the invariant, also exercise the
    // full read() path on the fixed build so mutations keep exploring deeper.
    if (hret != 0)
    {
        pcl::PCLPointCloud2 cloud_blob2;
        pcl::PLYReader reader2;
        reader2.read (filename, cloud_blob2);
    }

    unlink(filename);
    return 0;
}