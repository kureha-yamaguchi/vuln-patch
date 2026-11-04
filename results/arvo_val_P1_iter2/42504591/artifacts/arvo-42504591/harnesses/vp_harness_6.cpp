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

#include <Eigen/Geometry>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Keep the reference harness's bytes-to-API mapping: the PoC is the raw
    // PLY file contents written to a temp file and handed to the reader.
    char filename[256];
    sprintf(filename, "/tmp/libfuzzer_hdr.%d", static_cast<int>(getpid()));

    FILE *fp = fopen(filename, "wb");
    if (!fp)
        return 0;
    if (size)
        fwrite(data, 1, size, fp);
    fclose(fp);

    const std::string fname(filename);

    // NEW ROUTE: drive the same bytes directly through the public
    // PLYReader::readHeader entry point. This is the exact frame named in the
    // crash report (io/src/ply_io.cpp:536) and is NOT reached by the accepted
    // harnesses, which only call read()/loadPLYFile(). readHeader() runs the
    // full header parse (parse -> parse_scalar_property ->
    // vertexScalarPropertyCallback), the same call chain that overflows
    // cloud_->data when the declared vertex count / property layout and the
    // allocated buffer disagree.
    {
        pcl::PLYReader reader;
        pcl::PCLPointCloud2 cloud_blob;
        Eigen::Vector4f origin;
        Eigen::Quaternionf orientation;
        int ply_version = 0;
        int data_type = 0;
        unsigned int data_idx = 0;

        // readHeader(file_name, cloud, origin, orientation,
        //            ply_version, data_type, data_idx, offset)
        reader.readHeader (fname, cloud_blob, origin, orientation,
                           ply_version, data_type, data_idx, 0);
    }

    // Also exercise the full read() path over the same bytes so that on the
    // fixed build (where the header overflow is gone) the fuzzer still gets to
    // explore the body-parsing continuation from the same seed.
    {
        pcl::PLYReader reader;
        pcl::PCLPointCloud2 cloud_blob;
        reader.read (fname, cloud_blob);
    }

    unlink(filename);
    return 0;
}