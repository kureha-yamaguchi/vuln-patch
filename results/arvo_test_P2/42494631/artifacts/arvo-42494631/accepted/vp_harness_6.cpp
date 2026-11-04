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

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    char filename[256];
    snprintf(filename, sizeof(filename), "/tmp/libfuzzer.%d", getpid());

    FILE *fp = fopen(filename, "wb");
    if (!fp)
        return 0;
    fwrite(data, size, 1, fp);
    fclose(fp);

    const std::string fname(filename);

    // Route 1: header-only parsing through the public readHeader entry point.
    // This drives PLYReader::parse -> ply_parser::parse -> property definition
    // callbacks -> amendProperty without going through PLYReader::read.
    {
        pcl::PCLPointCloud2 header_cloud;
        pcl::PLYReader header_reader;
        Eigen::Vector4f origin;
        Eigen::Quaternionf orientation;
        int ply_version = 0;
        int data_type = 0;
        unsigned int data_idx = 0;
        header_reader.readHeader(fname, header_cloud, origin, orientation,
                                 ply_version, data_type, data_idx, 0);
    }

    // Route 2: full read using the origin/orientation overload, then a
    // write/re-read round trip through PLYWriter to re-enter the header
    // parsing with a library-generated property list.
    pcl::PCLPointCloud2 cloud;
    Eigen::Vector4f origin;
    Eigen::Quaternionf orientation;
    int ply_version = 0;
    int res;
    {
        pcl::PLYReader reader;
        res = reader.read(fname, cloud, origin, orientation, ply_version, 0);
    }
    unlink(filename);

    if (res >= 0 && !cloud.data.empty() && !cloud.fields.empty() &&
        static_cast<std::size_t>(cloud.width) * cloud.height > 0 &&
        static_cast<std::size_t>(cloud.width) * cloud.height < 100000) {
        char outname[256];
        snprintf(outname, sizeof(outname), "/tmp/libfuzzer_out.%d.ply", getpid());
        pcl::PLYWriter writer;
        bool binary = (size > 0) && (data[size - 1] & 1);
        int wres;
        if (binary)
            wres = writer.writeBinary(std::string(outname), cloud, origin, orientation, true);
        else
            wres = writer.writeASCII(std::string(outname), cloud, origin, orientation, 8, true);
        if (wres == 0) {
            pcl::PCLPointCloud2 cloud2;
            pcl::PLYReader reader2;
            Eigen::Vector4f origin2;
            Eigen::Quaternionf orientation2;
            int v2 = 0, dt2 = 0;
            unsigned int di2 = 0;
            {
                pcl::PCLPointCloud2 hdr2;
                pcl::PLYReader hreader2;
                hreader2.readHeader(std::string(outname), hdr2, origin2, orientation2,
                                    v2, dt2, di2, 0);
            }
            reader2.read(std::string(outname), cloud2, origin2, orientation2, v2, 0);
        }
        unlink(outname);
    }
    return 0;
}