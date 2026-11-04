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

// H3: drive PLYReader into vertexScalarPropertyCallback<double> by constructing
// a PLY whose vertex property is declared 'float64'. The template instantiation
// for double makes the same unchecked memcpy with sizeof(double)=8; the buffer
// is sized from the header-declared vertex count but the number of scalar tokens
// in the body is attacker-controlled. We take a distinct route from the covered
// harnesses: readHeader() first (a different entry than the generic read()),
// then readHeaderPLY/read on the SAME crafted float64 container.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 4)
        return 0;

    // Carve the controlling field: the declared vertex count. Give the fuzzer
    // the full 16-bit range so it can make the declared count disagree with the
    // number of float64 tokens we splice in from the payload.
    unsigned int decl_count =
        (static_cast<unsigned int>(data[0]) << 8) | static_cast<unsigned int>(data[1]);

    // Number of properties to declare (1..4), carved so layout/point_step varies.
    unsigned int nprops = (data[2] % 4u) + 1u;

    const uint8_t *payload = data + 3;
    size_t payload_len = size - 3;

    // Build the float64 PLY container in the harness so the library starts
    // inside the right dialect (ascii + float64 vertex properties).
    std::string ply;
    ply.reserve(payload_len + 256);
    ply += "ply\n";
    ply += "format ascii 1.0\n";
    ply += "element vertex ";
    {
        char num[32];
        snprintf(num, sizeof(num), "%u", decl_count);
        ply += num;
    }
    ply += "\n";

    static const char *names[4] = {"x", "y", "z", "intensity"};
    for (unsigned int i = 0; i < nprops; ++i) {
        ply += "property float64 ";
        ply += names[i];
        ply += "\n";
    }
    ply += "end_header\n";

    // Splice the fuzz payload into the data body: whitespace-separated numeric
    // tokens. We emit the raw bytes as-is except we ensure tokens are separated
    // so parse_scalar_property reads them one by one. The fuzzer owns how many
    // tokens appear, independent of decl_count -> drives the overflow site.
    for (size_t i = 0; i < payload_len; ++i) {
        unsigned char c = payload[i];
        // Keep printable numeric-ish chars; turn others into separators so the
        // body remains a stream of tokens the ascii scalar parser will consume.
        if ((c >= '0' && c <= '9') || c == '.' || c == '-' || c == '+' ||
            c == 'e' || c == 'E') {
            ply += static_cast<char>(c);
        } else {
            ply += ' ';
        }
    }
    ply += "\n";

    // Write to a temp file (PLYReader API is file-based).
    char filename[256];
    snprintf(filename, sizeof(filename), "/tmp/libfuzzer_h3.%d", getpid());
    FILE *fp = fopen(filename, "wb");
    if (!fp)
        return 0;
    fwrite(ply.data(), 1, ply.size(), fp);
    fclose(fp);

    // Route 1: readHeader() directly — a distinct public entry point that sets
    // up cloud_ and allocation state via parse() over the float64-declared
    // header, exercising scalarPropertyDefinitionCallback<double> binding.
    {
        pcl::PCLPointCloud2 cloud_blob;
        pcl::PLYReader reader;
        Eigen::Vector4f origin;
        Eigen::Quaternionf orientation;
        int ply_version = 0;
        int data_type = 0;
        unsigned int data_idx = 0;
        reader.readHeader(filename, cloud_blob, origin, orientation,
                          ply_version, data_type, data_idx, 0);
    }

    // Route 2: full read() on the SAME float64 container — re-walks the body and
    // reaches vertexScalarPropertyCallback<double> through parse_scalar_property.
    {
        pcl::PCLPointCloud2 cloud_blob;
        pcl::PLYReader reader;
        reader.read(filename, cloud_blob);
    }

    unlink(filename);
    return 0;
}