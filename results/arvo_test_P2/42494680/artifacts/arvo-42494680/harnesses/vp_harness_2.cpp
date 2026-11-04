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

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    char filename[256];
    char outname[256];
    snprintf(filename, sizeof(filename), "/tmp/libfuzzer.%d", getpid());
    snprintf(outname, sizeof(outname), "/tmp/libfuzzer.out.%d.ply", getpid());

    FILE *fp = fopen(filename, "wb");
    if (!fp)
        return 0;
    fwrite(data, size, 1, fp);
    fclose(fp);

    // Route 1: header-only entry point. In PLYReader this drives the full
    // ply_parser with the vertex scalar/list/color/alpha callbacks bound,
    // writing into the cloud sized from the header.
    {
        pcl::PLYReader hdr_reader;
        pcl::PCLPointCloud2 hdr_cloud;
        Eigen::Vector4f origin;
        Eigen::Quaternionf orientation;
        int ply_version = 0;
        int data_type = 0;
        unsigned int data_idx = 0;
        hdr_reader.readHeader(filename, hdr_cloud, origin, orientation,
                              ply_version, data_type, data_idx, 0);
    }

    // Route 2: PolygonMesh read (enables face callbacks / polygons_ path),
    // then push the parsed mesh back through the binary mesh writer.
    {
        pcl::PLYReader mesh_reader;
        pcl::PolygonMesh mesh;
        int r = mesh_reader.read(filename, mesh, 0);
        if (r >= 0 && !mesh.cloud.data.empty()) {
            std::size_t nr_points =
                static_cast<std::size_t>(mesh.cloud.width) * mesh.cloud.height;
            if (nr_points > 0) {
                pcl::io::savePLYFileBinary(outname, mesh);
                // Re-read what we wrote as a cloud (round trip through reader).
                pcl::PLYReader rt_reader;
                pcl::PCLPointCloud2 rt_cloud;
                rt_reader.read(outname, rt_cloud, 0);
                unlink(outname);
            }
        }
    }

    // Anchor: same call as the reference harness.
    pcl::PCLPointCloud2 cloud_blob;
    pcl::PLYReader reader;
    int res = reader.read(filename, cloud_blob);

    // Round trip through PLYWriter (binary and ascii) and re-read.
    if (res >= 0 && !cloud_blob.data.empty() &&
        cloud_blob.width * cloud_blob.height > 0 &&
        cloud_blob.data.size() >=
            static_cast<std::size_t>(cloud_blob.width) * cloud_blob.height *
                cloud_blob.point_step) {
        pcl::PLYWriter writer;
        Eigen::Vector4f origin = Eigen::Vector4f::Zero();
        Eigen::Quaternionf orientation = Eigen::Quaternionf::Identity();
        bool binary = (size & 1) != 0;
        if (writer.write(outname, cloud_blob, origin, orientation, binary, false) >= 0) {
            pcl::PLYReader reader2;
            pcl::PCLPointCloud2 cloud2;
            reader2.read(outname, cloud2);
        }
        unlink(outname);
    }

    unlink(filename);
    return 0;
}