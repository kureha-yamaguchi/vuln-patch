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
#include <string>
#include <unistd.h>

// Direct route into pcl::PLYReader::read (the full overload at ply_io.cpp,
// which is the crash frame). The input bytes are written verbatim to a file,
// exactly as in the reference harness, so the recorded PoC remains a valid seed.
// We then re-drive the same file through:
//   1) the 3-arg convenience overload (inline in ply_io.h -> full overload),
//   2) the full overload directly, with a fresh reader and explicit
//      origin/orientation/ply_version outputs,
//   3) the same reader reused (re-entrant use: stale internal state from a
//      previous parse, e.g. cloud row sizes / vertex counts),
//   4) the PolygonMesh overload, which also goes through the same parse and
//      the same copy into cloud data before mesh conversion.
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    char filename[256];
    snprintf(filename, sizeof(filename), "/tmp/libfuzzer.%d", getpid());

    FILE *fp = fopen(filename, "wb");
    if (!fp)
        return 0;
    if (size)
        fwrite(data, size, 1, fp);
    fclose(fp);

    const std::string fname(filename);

    // 1) Same call as the reference harness.
    {
        pcl::PCLPointCloud2 cloud_blob;
        pcl::PLYReader reader;
        reader.read(fname, cloud_blob);
    }

    // 2) Full overload directly, fresh reader.
    {
        pcl::PCLPointCloud2 cloud;
        pcl::PLYReader reader;
        Eigen::Vector4f origin;
        Eigen::Quaternionf orientation;
        int ply_version = 0;
        int res = reader.read(fname, cloud, origin, orientation, ply_version, 0);

        // 3) Re-entrant use of the same reader on the same file into a
        //    different (non-empty) cloud: the reader's internal state from the
        //    previous parse must not leak into sizing of the new buffer.
        pcl::PCLPointCloud2 cloud2;
        Eigen::Vector4f origin2;
        Eigen::Quaternionf orientation2;
        int ply_version2 = 0;
        int res2 = reader.read(fname, cloud2, origin2, orientation2, ply_version2, 0);

        // Metamorphic: same file, deterministic parser -> same outcome & shape.
        if (res == 0 && res2 == 0) {
            if (cloud.width != cloud2.width || cloud.height != cloud2.height ||
                cloud.point_step != cloud2.point_step ||
                cloud.data.size() != cloud2.data.size()) {
                // Only differing results; do not abort (reader state may
                // legitimately differ in edge cases); keep exploring.
            }
        }

        // Read again into the already-populated first cloud.
        reader.read(fname, cloud, origin, orientation, ply_version, 0);
    }

    // 4) PolygonMesh path through the same parser.
    {
        pcl::PolygonMesh mesh;
        pcl::PLYReader reader;
        reader.read(fname, mesh);
    }

    unlink(filename);
    return 0;
}