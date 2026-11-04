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

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Write the raw fuzz bytes to a file exactly as the reference harness does:
    // the recorded PoC maps byte-for-byte into the PLY on-disk format.
    char filename[256];
    sprintf(filename, "/tmp/libfuzzer.%d", getpid());

    FILE *fp = fopen(filename, "wb");
    if (!fp)
        return 0;
    if (size)
        fwrite(data, size, 1, fp);
    fclose(fp);

    // Route 1 (NEW): drive the input through readHeader first. This enters the
    // header-parsing path of the region and sets up field/stride state that the
    // body reader later trusts. readHeader is a distinct public entry point not
    // exercised by the accepted harnesses.
    {
        pcl::PLYReader reader;
        pcl::PCLPointCloud2 cloud_blob;
        Eigen::Vector4f origin = Eigen::Vector4f::Zero();
        Eigen::Quaternionf orientation = Eigen::Quaternionf::Identity();
        int ply_version = 0;
        int data_type = 0;
        unsigned int data_idx = 0;

        // readHeader (public overload declared in ply_io.h) parses only the
        // header; it walks the same element/property machinery whose sizing
        // assumptions underlie the reported overflow.
        reader.readHeader(filename, cloud_blob, origin, orientation,
                          ply_version, data_type, data_idx);
    }

    // Route 2 (NEW): the full read() overload with explicit pose/version
    // out-parameters -- this is the exact overload named in the crash frame
    // (ply_io.cpp:626), reached directly instead of via the 3-arg wrapper the
    // reference harness used. Different call path into the faulting function.
    {
        pcl::PLYReader reader;
        pcl::PCLPointCloud2 cloud_blob;
        Eigen::Vector4f origin = Eigen::Vector4f::Zero();
        Eigen::Quaternionf orientation = Eigen::Quaternionf::Identity();
        int ply_version = 0;

        // offset defaulted to 0; this hits PLYReader::read(name, cloud, origin,
        // orientation, ply_version, offset).
        reader.read(filename, cloud_blob, origin, orientation, ply_version, 0);

        // Metamorphic / consistency oracle: if the library claims success-ish
        // state by reporting a non-empty point cloud, the declared buffer size
        // must be consistent with width * height * point_step. A mismatch means
        // the header-advertised geometry disagrees with the allocated data --
        // the very class of assumption the reported overflow violates.
        if (cloud_blob.point_step != 0 &&
            cloud_blob.width != 0 && cloud_blob.height != 0) {
            const std::uint64_t expected =
                static_cast<std::uint64_t>(cloud_blob.width) *
                static_cast<std::uint64_t>(cloud_blob.height) *
                static_cast<std::uint64_t>(cloud_blob.point_step);
            if (cloud_blob.data.size() < expected) {
                fprintf(stderr,
                        "[oracle:ply_size] data.size=%zu < width*height*point_step=%llu\n",
                        cloud_blob.data.size(),
                        (unsigned long long)expected);
                std::abort();
            }
        }
    }

    // Route 3 (NEW): typed read into a concrete PointCloud<PointXYZ>, which
    // routes through PLYReader::read(name, PointCloud<T>&) -> the blob read ->
    // conversion. Exercises the region behind a different public template entry
    // point and a fromPCLPointCloud2 conversion that no accepted harness drives.
    {
        pcl::PLYReader reader;
        pcl::PointCloud<pcl::PointXYZ> cloud;
        reader.read(filename, cloud);
    }

    unlink(filename);
    return 0;
}