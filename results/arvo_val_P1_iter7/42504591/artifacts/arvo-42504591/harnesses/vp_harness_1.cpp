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

// H2: drive pcl::io::ply::ply_parser::parse_scalar_property<float> (ascii branch)
//
// Root cause: vertexScalarPropertyCallback writes at
//   vertex_count_ * point_step + vertex_offset_before_
// into cloud_->data, which is sized from the header-declared 'element vertex N'
// count and property list. The ascii parse_scalar_property emits a callback for
// every whitespace-separated token in the body without re-validating the running
// write offset against the allocation. So an ascii PLY whose body contains more
// scalar tokens than (N * properties) overflows.
//
// Strategy: build an ascii PLY container in-harness with a fixed magic/version
// header. We carve the declared vertex count and the property-list length from
// the fuzz bytes (NOT clamped to safe values — the fuzzer owns the mismatch),
// then splice the remaining fuzz bytes verbatim as the ascii body so that the
// number of body tokens is free to exceed the declared allocation.
//
// The reference harness turns (data,size) into a file passed to reader.read();
// we keep that bytes->file->read() mapping so the recorded PoC remains a valid
// seed, but we construct the ascii dialect explicitly and let the body be driven
// by the fuzzer.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 4)
        return 0;

    // Carve controlling header fields from the first bytes.
    // Declared vertex count: fuzzer-controlled, intentionally unbounded within
    // a 16-bit range so it can be tiny relative to the body.
    unsigned int vertex_count =
        (static_cast<unsigned int>(data[0]) << 8) | static_cast<unsigned int>(data[1]);

    // Number of float32 vertex properties (1..8): defines point_step.
    unsigned int n_props = (data[2] % 8) + 1;

    const uint8_t *body = data + 3;
    size_t body_len = size - 3;

    // Build the PLY text container.
    std::string ply;
    ply.reserve(body_len + 256);
    ply += "ply\n";
    ply += "format ascii 1.0\n";
    ply += "element vertex ";
    {
        char num[32];
        std::snprintf(num, sizeof(num), "%u", vertex_count);
        ply += num;
    }
    ply += "\n";

    static const char *prop_names[8] = {
        "x", "y", "z", "nx", "ny", "nz", "u", "v"
    };
    for (unsigned int i = 0; i < n_props; ++i) {
        ply += "property float32 ";
        ply += prop_names[i];
        ply += "\n";
    }
    ply += "end_header\n";

    // Splice the remaining fuzz bytes verbatim as the ascii body. These bytes
    // become the whitespace-separated scalar tokens that drive the per-token
    // callback. The count of tokens is entirely fuzzer-controlled and may
    // greatly exceed vertex_count * n_props.
    ply.append(reinterpret_cast<const char *>(body), body_len);
    // Trailing newline helps ascii token scanning terminate cleanly.
    ply += "\n";

    // Write to a temp file and drive the real public API, as the reference
    // harness does (read() -> readHeader -> parse -> parse_scalar_property).
    char filename[256];
    std::snprintf(filename, sizeof(filename), "/tmp/libfuzzer.%d", getpid());

    FILE *fp = std::fopen(filename, "wb");
    if (!fp)
        return 0;
    std::fwrite(ply.data(), 1, ply.size(), fp);
    std::fclose(fp);

    pcl::PCLPointCloud2 cloud_blob;
    pcl::PLYReader reader;
    reader.read(filename, cloud_blob);

    unlink(filename);
    return 0;
}