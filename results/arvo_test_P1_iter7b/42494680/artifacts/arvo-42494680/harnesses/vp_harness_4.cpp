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

// H5: drive PLYReader through a vertex element carrying color + list
// properties so that vertexBeginCallback / vertexScalarPropertyCallback /
// vertexListPropertyCallback write into cloud_->data sized by the declared
// vertex count. The fuzzer controls the declared N and the body data, so a
// mismatch between declared count/property layout and the actual records
// pushes writes past the resized buffer. We build the header in the harness
// and splice the fuzz bytes into the body + the count field.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Carve the declared vertex count from the first 2 bytes so the fuzzer
    // owns it directly (full range, no clamping to "safe" values).
    if (size < 2)
        return 0;

    unsigned int declared_n =
        static_cast<unsigned int>(data[0]) |
        (static_cast<unsigned int>(data[1]) << 8);

    const uint8_t *body = data + 2;
    size_t body_size = size - 2;

    // Build a vertex element rich in color + list properties. This is the
    // branch H5 targets: vertexBeginCallback resizes cloud_->data to
    // declared_n * point_step, and the per-record callbacks index into it.
    char header[512];
    int hn = snprintf(header, sizeof(header),
        "ply\n"
        "format ascii 1.0\n"
        "element vertex %u\n"
        "property float x\n"
        "property float y\n"
        "property float z\n"
        "property uchar red\n"
        "property uchar green\n"
        "property uchar blue\n"
        "property uchar alpha\n"
        "property list uchar float extra\n"
        "end_header\n",
        declared_n);

    if (hn <= 0)
        return 0;

    // Assemble the full file: fixed header + fuzz-controlled body.
    std::string file;
    file.reserve(static_cast<size_t>(hn) + body_size);
    file.append(header, static_cast<size_t>(hn));
    file.append(reinterpret_cast<const char *>(body), body_size);

    // Write to a temp file (PLYReader::read takes a path). Keep per-input
    // work small; the reference harness uses the same mechanism so the PoC
    // remains a valid seed.
    char filename[256];
    snprintf(filename, sizeof(filename), "/tmp/ply_h5.%d", getpid());

    FILE *fp = fopen(filename, "wb");
    if (!fp)
        return 0;
    fwrite(file.data(), 1, file.size(), fp);
    fclose(fp);

    // Route 1 (new): drive the parsed vertex state through the templated
    // loadPLYFile -> PLYReader::read<PointT> path which then performs
    // fromPCLPointCloud2, exercising a different consumer of the possibly
    // under-sized data buffer than the raw PCLPointCloud2 read.
    {
        pcl::PointCloud<pcl::PointXYZRGBA> typed;
        pcl::io::loadPLYFile(filename, typed);
        (void)typed;
    }

    // Route 2 (anchor region): the raw PCLPointCloud2 read, exercising
    // vertexBeginCallback/vertexScalarPropertyCallback/vertexListProperty
    // directly against a buffer sized from the fuzzer-controlled count.
    {
        pcl::PCLPointCloud2 cloud_blob;
        pcl::PLYReader reader;
        Eigen::Vector4f origin = Eigen::Vector4f::Zero();
        Eigen::Quaternionf orientation = Eigen::Quaternionf::Identity();
        int ply_version = 0;
        reader.read(std::string(filename), cloud_blob, origin, orientation,
                    ply_version);

        // Oracle: for a successfully parsed cloud, the data buffer must be
        // large enough to hold width*height records at point_step. Any
        // correct implementation keeps data.size() >= width*height*point_step;
        // a short buffer here means a downstream reader would overrun.
        if (cloud_blob.point_step != 0 &&
            cloud_blob.width != 0 && cloud_blob.height != 0) {
            // guard against multiply overflow before comparing
            unsigned long long need =
                static_cast<unsigned long long>(cloud_blob.width) *
                static_cast<unsigned long long>(cloud_blob.height) *
                static_cast<unsigned long long>(cloud_blob.point_step);
            if (need <= (1ull << 40)) {  // ignore absurd declared sizes
                if (cloud_blob.data.size() <
                    static_cast<size_t>(need)) {
                    fprintf(stderr,
                        "[oracle:H5] data buffer (%zu) smaller than "
                        "width*height*point_step (%llu)\n",
                        cloud_blob.data.size(), need);
                    std::abort();
                }
            }
        }
    }

    unlink(filename);
    return 0;
}