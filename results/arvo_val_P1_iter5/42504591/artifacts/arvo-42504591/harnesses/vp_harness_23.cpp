#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <unistd.h>
#include <string>

#include <pcl/io/ply_io.h>
#include <pcl/conversions.h>
#include <pcl/PolygonMesh.h>
#include <pcl/PCLPointCloud2.h>
#include <pcl/point_cloud.h>
#include <pcl/point_types.h>

// H2: drive pcl::io::ply::ply_parser::parse_scalar_property<float> through the
// BINARY little-endian branch (istream.read path) rather than the ascii
// lexical_cast path the recorded PoC takes. The vertex element count K is
// carved directly from the fuzz bytes and left completely unclamped, so the
// body can deliver far more scalar-property callbacks than endHeaderCallback
// sized cloud_->data for -- the exact unbounded-write assumption named in the
// root cause, reached via a dialect the ascii PoC never exercises.
//
// New route vs. the accepted set: we additionally drive the SAME bytes through
// pcl::io::ply::PLYReader::readHeader/read in the binary branch, and we build a
// binary_little_endian container in-harness so the fuzzer starts inside the
// right dialect. We also call readHeader explicitly (header-only parse) before
// the full read, exercising parse() -> parse_scalar_property header setup.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 4)
        return 0;

    // Carve the controlling vertex count K from the first 4 fuzz bytes.
    // Left fully unclamped (any 32-bit value) so the fuzzer can create a wild
    // mismatch between declared vertex count and actual binary payload length.
    uint32_t K = (uint32_t)data[0] |
                 ((uint32_t)data[1] << 8) |
                 ((uint32_t)data[2] << 16) |
                 ((uint32_t)data[3] << 24);

    const uint8_t *payload = data + 4;
    size_t payload_len = size - 4;

    // Build a binary_little_endian PLY with a single float property 'x'.
    // The header forces parse_scalar_property into its binary branch.
    char header[256];
    int hlen = snprintf(header, sizeof(header),
                        "ply\n"
                        "format binary_little_endian 1.0\n"
                        "element vertex %u\n"
                        "property float x\n"
                        "end_header\n",
                        (unsigned)K);
    if (hlen <= 0 || hlen >= (int)sizeof(header))
        return 0;

    // Compose the file: fixed header + raw little-endian float payload (the
    // fuzzer owns these bytes, read directly via istream.read()).
    char filename[256];
    snprintf(filename, sizeof(filename), "/tmp/libfuzzer_h2.%d", (int)getpid());

    FILE *fp = fopen(filename, "wb");
    if (!fp)
        return 0;
    fwrite(header, 1, (size_t)hlen, fp);
    if (payload_len)
        fwrite(payload, 1, payload_len, fp);
    fclose(fp);

    std::string fname(filename);

    // Route-in #1: header-only parse exercising parse()/parse_scalar_property
    // setup in the binary dialect (does not consume the body).
    {
        pcl::PCLPointCloud2 header_blob;
        Eigen::Vector4f origin;
        Eigen::Quaternionf orientation;
        int file_version = 0;
        int dummy1 = 0, dummy2 = 0;
        unsigned int dummy3 = 0;
        pcl::PLYReader hr;
        hr.readHeader(fname, header_blob, origin, orientation,
                      file_version, dummy1 /*unused*/, dummy3, 0);
        // dummy2 referenced to avoid unused warnings on some signatures
        (void)dummy2;
    }

    // Route-in #2: full read -> drives the body consumption loop, where
    // vertex_count_ advances past the allocated cloud_->data via the binary
    // parse_scalar_property<float> -> vertexScalarPropertyCallback<float>
    // write-past-end (H2).
    {
        pcl::PCLPointCloud2 cloud_blob;
        pcl::PLYReader reader;
        reader.read(fname, cloud_blob);
    }

    unlink(filename);
    return 0;
}