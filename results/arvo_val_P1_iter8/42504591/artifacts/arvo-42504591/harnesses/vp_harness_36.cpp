#include <pcl/io/ply_io.h>
#include <pcl/conversions.h>
#include <pcl/PolygonMesh.h>
#include <pcl/PCLPointCloud2.h>
#include <pcl/point_cloud.h>
#include <pcl/point_types.h>
#include <pcl/io/ascii_io.h>

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <unistd.h>

#include <Eigen/Geometry>

// Drive the fuzz bytes through pcl::ASCIIReader::read, a sibling reader that
// (like PLYReader) sizes a PCLPointCloud2 from header-declared dimensions and
// fills per-point data under the same "declared-count == data" assumption.
// This opens a NEW route into the region via a public entry point no accepted
// harness calls (ASCIIReader::read / setInputFields / setSepChars).
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    // Write the raw fuzz bytes to a temp file, exactly mirroring the reference
    // harness's byte-to-API mapping (no prefix consumed, no re-encoding).
    char filename[256];
    sprintf(filename, "/tmp/libfuzzer_ascii.%d", static_cast<int>(getpid()));
    FILE *fp = fopen(filename, "wb");
    if (!fp)
        return 0;
    fwrite(data, 1, size, fp);
    fclose(fp);

    // --- Route 1: ASCIIReader with a configured field layout ---
    // ASCIIReader expects a text file of whitespace/sep-separated numeric
    // columns matching its field map; it derives cloud dimensions and writes
    // per-point data, exercising the same trust-the-count memcpy class.
    try {
        pcl::ASCIIReader areader;

        // Configure the reader to interpret the fuzz bytes as a point cloud.
        areader.setInputFields<pcl::PointXYZ>();
        areader.setSepChars(" \t\r,");
        areader.setExtension(".txt");

        pcl::PCLPointCloud2 cloud;
        Eigen::Vector4f origin = Eigen::Vector4f::Zero();
        Eigen::Quaternionf orientation = Eigen::Quaternionf::Identity();
        int file_version = 0;

        areader.read(filename, cloud, origin, orientation, file_version, 0);
    } catch (...) {
        unlink(filename);
        return 0;
    }

    // --- Route 2: same bytes, a richer field layout (PointXYZI) ---
    // A different per-point size (extra intensity field) drives a parallel
    // offset/stride computation over the same declared-count assumption.
    try {
        pcl::ASCIIReader areader2;
        areader2.setInputFields<pcl::PointXYZI>();
        areader2.setSepChars(" \t\r,;");
        areader2.setExtension(".txt");

        pcl::PCLPointCloud2 cloud2;
        Eigen::Vector4f origin2 = Eigen::Vector4f::Zero();
        Eigen::Quaternionf orientation2 = Eigen::Quaternionf::Identity();
        int file_version2 = 0;

        areader2.read(filename, cloud2, origin2, orientation2, file_version2, 0);
    } catch (...) {
        unlink(filename);
        return 0;
    }

    unlink(filename);
    return 0;
}