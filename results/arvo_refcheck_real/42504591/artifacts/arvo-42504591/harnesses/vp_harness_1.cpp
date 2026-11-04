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

// H2: drive PLYReader::vertexScalarPropertyCallback<double> / integer
// specializations.  We synthesise a PLY header whose vertex element declares
// float64 / int32 properties (unlike the float32 PoC), so that
// scalarPropertyDefinitionCallback<double>/<int> wires up the double/int
// callback, and the same unbounded memcpy into cloud_->data is exercised
// through a different template instantiation.
//
// The fuzzer OWNS:
//   - the declared vertex count N (carved from the first bytes, full range),
//   - which property types are declared (carved as a selector),
//   - the row data that follows the header.
//
// We keep the reference harness's byte->API mapping (write to a file, call
// reader.read(filename, cloud)) so the recorded PoC stays a valid seed, but we
// splice the fuzz bytes into a header that forces the double/int dialect.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 4)
        return 0;

    // Carve the controlling vertex count straight from the fuzz bytes and give
    // libFuzzer the whole 32-bit range (do NOT clamp to a "safe" value — the
    // whole point is to let the declared count exceed the allocation).
    uint32_t vertex_count =
        (uint32_t)data[0] | ((uint32_t)data[1] << 8) |
        ((uint32_t)data[2] << 16) | ((uint32_t)data[3] << 24);

    // Next byte selects the property layout (which scalar specialization the
    // callback machinery instantiates).
    uint8_t layout = (size > 4) ? data[4] : 0;

    // Remaining bytes are the row payload spliced verbatim after the header.
    const uint8_t *payload = data + 5;
    size_t payload_len = (size > 5) ? (size - 5) : 0;

    // Build the header forcing double / int property definitions.
    // We vary the declared properties by the layout selector so mutations can
    // reach each scalar-type template instantiation.
    char header[512];
    const char *props;
    switch (layout & 0x7) {
        case 0: props = "property float64 x\n"; break;
        case 1: props = "property float64 x\nproperty float64 y\nproperty float64 z\n"; break;
        case 2: props = "property int32 x\n"; break;
        case 3: props = "property int32 x\nproperty int32 y\nproperty int32 z\n"; break;
        case 4: props = "property float64 x\nproperty int32 y\n"; break;
        case 5: props = "property uint32 x\nproperty float64 y\n"; break;
        case 6: props = "property float64 x\nproperty float64 y\nproperty float64 z\n"
                        "property int32 r\nproperty int32 g\nproperty int32 b\n"; break;
        default: props = "property float64 x\nproperty float32 y\nproperty int32 z\n"; break;
    }

    int header_len = snprintf(
        header, sizeof(header),
        "ply\n"
        "format ascii 1.0\n"
        "element vertex %u\n"
        "%s"
        "end_header\n",
        vertex_count, props);

    if (header_len <= 0)
        return 0;
    if ((size_t)header_len >= sizeof(header))
        header_len = (int)sizeof(header) - 1;

    char filename[256];
    snprintf(filename, sizeof(filename), "/tmp/ply_h2_fuzz.%d", getpid());

    FILE *fp = fopen(filename, "wb");
    if (!fp)
        return 0;
    fwrite(header, 1, (size_t)header_len, fp);
    if (payload_len)
        fwrite(payload, 1, payload_len, fp);
    fclose(fp);

    // Drive the real public read() path, which flows through readHeader ->
    // parse -> ply_parser::parse -> parse_scalar_property<double/int> ->
    // vertexScalarPropertyCallback<double/int>.
    pcl::PCLPointCloud2 cloud_blob;
    pcl::PLYReader reader;
    reader.read(filename, cloud_blob);

    unlink(filename);
    return 0;
}