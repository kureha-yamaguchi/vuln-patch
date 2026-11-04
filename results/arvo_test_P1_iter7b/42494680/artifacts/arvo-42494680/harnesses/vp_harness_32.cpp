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

// H9 route: drive the PoC bytes through PLYReader::readHeader (a public entry
// point no accepted harness calls) BEFORE the anchored read.  readHeader builds
// cloud.fields / point_step / width / height from the parsed declarations
// without the vertex data being present.  We then run an ORACLE that checks a
// relation any correct implementation must satisfy: point_step must equal the
// sum of the field sizes, and data.size() must equal width*height*point_step
// after a successful read.  A fix that merely suppresses the memcpy symptom but
// leaves the header/data-size relationship inconsistent is caught here even if
// no sanitizer fires.

static unsigned long fieldTypeSize(int dt)
{
    switch (dt)
    {
        case pcl::PCLPointField::INT8:
        case pcl::PCLPointField::UINT8:
            return 1;
        case pcl::PCLPointField::INT16:
        case pcl::PCLPointField::UINT16:
            return 2;
        case pcl::PCLPointField::INT32:
        case pcl::PCLPointField::UINT32:
        case pcl::PCLPointField::FLOAT32:
            return 4;
        case pcl::PCLPointField::FLOAT64:
            return 8;
        default:
            return 0;
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size == 0)
        return 0;

    // Keep the reference harness byte-to-API mapping EXACTLY: write the raw
    // fuzz bytes to a file and feed that path to the reader.
    char filename[256];
    sprintf(filename, "/tmp/libfuzzer_hdr.%d", static_cast<int>(getpid()));

    FILE *fp = fopen(filename, "wb");
    if (!fp)
        return 0;
    fwrite(data, 1, size, fp);
    fclose(fp);

    // ---- NEW ROUTE: parse only the header via the public readHeader() ----
    {
        pcl::PLYReader header_reader;
        pcl::PCLPointCloud2 header_cloud;
        Eigen::Vector4f origin = Eigen::Vector4f::Zero();
        Eigen::Quaternionf orientation = Eigen::Quaternionf::Identity();
        int ply_version = 0;
        int data_type = 0;
        unsigned int data_idx = 0;

        int hres = header_reader.readHeader(filename, header_cloud, origin,
                                            orientation, ply_version,
                                            data_type, data_idx);

        if (hres >= 0)
        {
            // Oracle: the declared point_step must be at least the sum of the
            // field sizes computed from datatype*count.  If point_step is
            // smaller than the space the fields claim to occupy, every per-point
            // write/copy that trusts point_step will read or write out of the
            // field layout -- exactly the trust-the-declared-sizes assumption
            // the crash depends on.
            unsigned long sum = 0;
            for (std::size_t i = 0; i < header_cloud.fields.size(); ++i)
            {
                unsigned long ts = fieldTypeSize(header_cloud.fields[i].datatype);
                unsigned long cnt = header_cloud.fields[i].count;
                if (cnt == 0) cnt = 1;
                sum += ts * cnt;
            }

            if (header_cloud.point_step > 0 &&
                sum > 0 &&
                sum > static_cast<unsigned long>(header_cloud.point_step))
            {
                fprintf(stderr,
                        "[oracle:H9-pointstep] field sizes sum=%lu exceed "
                        "declared point_step=%u\n",
                        sum, header_cloud.point_step);
                std::abort();
            }
        }
    }

    // ---- ANCHOR: reproduce the original route so the PoC still reaches the
    // vulnerable read() site on the vulnerable build. ----
    {
        pcl::PLYReader reader;
        pcl::PCLPointCloud2 cloud_blob;
        Eigen::Vector4f origin = Eigen::Vector4f::Zero();
        Eigen::Quaternionf orientation = Eigen::Quaternionf::Identity();
        int ply_version = 0;

        int rres = reader.read(filename, cloud_blob, origin, orientation,
                               ply_version);

        // Oracle: after a successful read of an organized cloud, the stored
        // data size must match width*height*point_step.  A fix that stops the
        // overflow but leaves data under-sized relative to the advertised
        // width/height leaves downstream fromPCLPointCloud2 reading past the
        // buffer -- a silent inconsistency any correct implementation avoids.
        if (rres >= 0 && cloud_blob.point_step > 0)
        {
            unsigned long expected =
                static_cast<unsigned long>(cloud_blob.width) *
                static_cast<unsigned long>(cloud_blob.height) *
                static_cast<unsigned long>(cloud_blob.point_step);
            if (expected != 0 && cloud_blob.data.size() < expected)
            {
                fprintf(stderr,
                        "[oracle:H9-datasize] data.size=%zu < "
                        "width*height*point_step=%lu\n",
                        cloud_blob.data.size(), expected);
                std::abort();
            }

            // If the relation holds, drive the (now consistent) blob through
            // the templated conversion that trusts width/height, exercising a
            // further consumer of the header-derived sizes.
            pcl::PointCloud<pcl::PointXYZ> xyz;
            pcl::fromPCLPointCloud2(cloud_blob, xyz);
        }
    }

    unlink(filename);
    return 0;
}