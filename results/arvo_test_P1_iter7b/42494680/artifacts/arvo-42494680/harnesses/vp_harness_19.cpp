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

// H8: pcl::io::loadPLYFile<pcl::PointXYZ> -> PLYReader::read<PointT>
//
// Route: write the fuzz bytes verbatim to a temp file (same byte-to-API
// mapping as the reference harness, which keeps the recorded PoC valid as a
// seed), but drive it through the templated loadPLYFile<PointXYZ> entry point
// instead of PLYReader::read(path, PCLPointCloud2&). That path calls the
// PCLPointCloud2 read AND THEN fromPCLPointCloud2, which trusts width/height
// (from obj_info num_cols/num_rows) against the data buffer the range_grid
// remap produced. The reference harness never exercises that conversion.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    char filename[256];
    sprintf(filename, "/tmp/libfuzzer_h8.%d", getpid());

    FILE *fp = fopen(filename, "wb");
    if (!fp)
        return 0;
    fwrite(data, 1, size, fp);
    fclose(fp);

    // New route #1: the templated typed read path. This runs read() into a
    // PCLPointCloud2 internally and then fromPCLPointCloud2, trusting
    // width*height*point_step against the data vector that range_grid
    // post-processing produced. On the fixed build this whole path runs and
    // the fuzzer explores the typed conversion region.
    {
        pcl::PointCloud<pcl::PointXYZ> cloud_xyz;
        pcl::io::loadPLYFile(filename, cloud_xyz);
    }

    // New route #2: typed RGB read, exercising a different field layout /
    // point_step in the conversion against the same obj_info-derived
    // width/height assumption.
    {
        pcl::PointCloud<pcl::PointXYZRGB> cloud_rgb;
        pcl::io::loadPLYFile(filename, cloud_rgb);
    }

    // Anchor: reproduce the recorded PoC's own site last, with the exact
    // byte-to-API mapping of the reference harness, so the seed still crashes
    // the vulnerable build and so the metamorphic oracle below can run on a
    // fixed build.
    pcl::PCLPointCloud2 cloud_blob;
    pcl::PLYReader reader;
    int result = reader.read(filename, cloud_blob);

    // Metamorphic / consistency oracle: for a successfully parsed blob, the
    // data buffer must hold at least width*height*point_step bytes. The typed
    // conversion (loadPLYFile above) indexes exactly that range, so a blob that
    // claims more organized points than it stores is a real invariant
    // violation even if no sanitizer fired on this particular path.
    if (result >= 0) {
        unsigned long need =
            static_cast<unsigned long>(cloud_blob.width) *
            static_cast<unsigned long>(cloud_blob.height) *
            static_cast<unsigned long>(cloud_blob.point_step);
        if (cloud_blob.point_step != 0 &&
            cloud_blob.width != 0 && cloud_blob.height != 0 &&
            need > cloud_blob.data.size()) {
            fprintf(stderr,
                    "[oracle:h8-dimensions] width*height*point_step (%lu) "
                    "exceeds data.size() (%zu)\n",
                    need, cloud_blob.data.size());
            std::abort();
        }
    }

    unlink(filename);
    return 0;
}