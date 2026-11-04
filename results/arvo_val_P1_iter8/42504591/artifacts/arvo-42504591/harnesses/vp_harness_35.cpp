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

#include <pcl/io/ascii_io.h>

// Drive the recorded PoC through the PLY path exactly like the reference
// harness (anchor), then open a NEW route by also feeding the same bytes
// through pcl::ASCIIReader::read (H8) -- a sibling reader that sizes a
// PCLPointCloud2 from header-declared counts and fills per-point data,
// making the same declared-count-equals-data assumption.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    char filename[256];
    sprintf(filename, "/tmp/libfuzzer.%d", getpid());

    FILE *fp = fopen(filename, "wb");
    if (!fp)
        return 0;
    fwrite(data, size, 1, fp);
    fclose(fp);

    // --- ANCHOR: the exact byte-to-API mapping of the reference harness.
    // The PoC crashes here on the vulnerable build.
    {
        pcl::PCLPointCloud2 cloud_blob;
        pcl::PLYReader reader;
        try {
            reader.read(filename, cloud_blob);
        } catch (...) {
            unlink(filename);
            return 0;
        }
    }

    // --- NEW ROUTE (H8): pcl::ASCIIReader::read on the same bytes.
    // ASCIIReader parses a text point file, sizing the cloud from the
    // declared header dimensions and filling rows; a mismatch between the
    // declared count and the actual data drives the same unbounded
    // declared-count assumption through a different reader.
    {
        pcl::ASCIIReader areader;
        pcl::PCLPointCloud2 acloud;
        Eigen::Vector4f origin = Eigen::Vector4f::Zero();
        Eigen::Quaternionf orientation = Eigen::Quaternionf::Identity();
        int file_version = 0;

        try {
            // Configure the reader to expect an XYZ layout so it writes
            // per-point data into a count-sized buffer. setInputFields with
            // an explicit field name/type list is the documented way, but
            // to stay within declared API we use the point-type overload.
            areader.setInputFields<pcl::PointXYZ>();
        } catch (...) {
            // ignore configuration errors
        }

        try {
            // 6-argument read overload (file_name, cloud, origin,
            // orientation, file_version, offset).
            areader.read(filename, acloud, origin, orientation, file_version, 0);
        } catch (...) {
            unlink(filename);
            return 0;
        }
    }

    unlink(filename);
    return 0;
}