#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <unistd.h>

#include <pcl/io/ply_io.h>
#include <pcl/conversions.h>
#include <pcl/PolygonMesh.h>
#include <pcl/PCLPointCloud2.h>
#include <pcl/point_cloud.h>
#include <pcl/point_types.h>

#include <Eigen/Core>
#include <Eigen/Geometry>

// H3: reach pcl::PLYReader::amendProperty via public entry points that the
// reference harness never calls: readHeader(), loadPLYFile() and
// read(file, PolygonMesh&). Each of these calls parse() -> the uchar
// scalarPropertyDefinitionCallback -> amendProperty("rgb","rgba",...).
//
// The anchor PoC header shape is kept so the recorded crash seed stays valid,
// but we DELIBERATELY drive the bytes through three NEW public routes before
// touching the generic read(file, PCLPointCloud2&) one. Any of readHeader /
// loadPLYFile / read(PolygonMesh) that reaches amendProperty while no "rgb"
// field exists hits the same reverse-iterator-past-begin root cause.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Need a plausible minimum to form a PLY header.
    if (size < 4)
        return 0;

    // Write the fuzz bytes unchanged to a temp file (parser wants a filename).
    char filename[256];
    std::snprintf(filename, sizeof(filename), "/tmp/plyh3.%d", (int)getpid());
    FILE *fp = std::fopen(filename, "wb");
    if (!fp)
        return 0;
    std::fwrite(data, 1, size, fp);
    std::fclose(fp);

    const std::string fname(filename);

    // Route 1: readHeader() -- public header-only entry point.
    // This exercises parse() + the scalar property definition callbacks
    // (and amendProperty) WITHOUT the full body read the reference harness does.
    {
        pcl::PLYReader reader;
        pcl::PCLPointCloud2 cloud;
        Eigen::Vector4f origin = Eigen::Vector4f::Zero();
        Eigen::Quaternionf orientation = Eigen::Quaternionf::Identity();
        int ply_version = 0;
        int data_type = 0;
        unsigned int data_offset = 0;
        reader.readHeader(fname, cloud, origin, orientation,
                          ply_version, data_type, data_offset, 0);
    }

    // Route 2: free function loadPLYFile() into a PCLPointCloud2.
    // Distinct public symbol (pcl::io::loadPLYFile) not called by the set.
    {
        pcl::PCLPointCloud2 cloud;
        pcl::io::loadPLYFile(fname, cloud);
    }

    // Route 3: read() into a PolygonMesh -- the mesh overload, a different
    // public entry point than read(file, PCLPointCloud2&). It runs the same
    // header parse (and amendProperty) then interprets faces, a path the
    // reference harness never walks.
    {
        pcl::PLYReader reader;
        pcl::PolygonMesh mesh;
        reader.read(fname, mesh);
    }

    // Route 4: free function loadPLYFile() into a PolygonMesh.
    {
        pcl::PolygonMesh mesh;
        pcl::io::loadPLYFile(fname, mesh);
    }

    std::unlink(filename);
    return 0;
}