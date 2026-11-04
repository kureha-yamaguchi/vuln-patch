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

// H7: public entry point pcl::PLYReader::read.
// Anchor route mirrors the PoC (write bytes to a temp file, call read),
// but opens a NEW route by:
//   (a) driving the SAME bytes through the TEMPLATED read<PointXYZ> overload
//       (a different public entry point / conversion path than the raw
//        PCLPointCloud2 read the reference harness uses), and
//   (b) adding a metamorphic oracle: any correct implementation must size
//       cloud.data to exactly width*height*point_step after a successful
//       read. A fix that only suppresses the overflow symptom but leaves the
//       header-derived dimensions inconsistent with the allocation will be
//       caught here even when no sanitizer fires.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    char filename[256];
    std::snprintf(filename, sizeof(filename), "/tmp/libfuzzer_h7.%d", (int)getpid());

    FILE *fp = std::fopen(filename, "wb");
    if (!fp)
        return 0;
    if (size)
        std::fwrite(data, 1, size, fp);
    std::fclose(fp);

    // Route 1 (new): typed PointCloud read overload — goes through the full
    // body-consumption loop plus the PCLPointCloud2 -> PointCloud conversion,
    // a path the generic reference harness never takes.
    {
        pcl::PointCloud<pcl::PointXYZ> typed_cloud;
        pcl::PLYReader reader;
        reader.read<pcl::PointXYZ>(filename, typed_cloud);
    }

    // Route 2: raw blob read (anchor), with a post-read sizing oracle.
    {
        pcl::PCLPointCloud2 cloud_blob;
        pcl::PLYReader reader;
        int ret = reader.read(filename, cloud_blob);

        if (ret == 0) {
            // Oracle: on a successful read the allocated data buffer must
            // cover exactly the declared geometry. If the library ever
            // reports dimensions whose product (times point_step) exceeds
            // the size it actually allocated, the sizing assumption that the
            // vertex callbacks rely on has been violated even if no write
            // happened to overrun during this particular body.
            const std::size_t w   = static_cast<std::size_t>(cloud_blob.width);
            const std::size_t h   = static_cast<std::size_t>(cloud_blob.height);
            const std::size_t ps  = static_cast<std::size_t>(cloud_blob.point_step);
            const std::size_t have = cloud_blob.data.size();

            // Only flag genuine inconsistencies (guard against overflow in
            // the product itself so we don't false-positive on huge headers).
            if (ps != 0 && w != 0 && h != 0) {
                // Check w*h won't overflow before multiplying by ps.
                if (w <= (static_cast<std::size_t>(-1) / h)) {
                    std::size_t npts = w * h;
                    if (npts <= (static_cast<std::size_t>(-1) / ps)) {
                        std::size_t need = npts * ps;
                        if (need > have) {
                            std::fprintf(stderr,
                                "[oracle:ply-alloc] declared geometry "
                                "(width=%zu height=%zu point_step=%zu => %zu bytes) "
                                "exceeds allocated data size %zu\n",
                                w, h, ps, need, have);
                            std::abort();
                        }
                    }
                }
            }
        }
    }

    unlink(filename);
    return 0;
}