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

// H2: drive pcl::io::ply::ply_parser::parse_scalar_property<double>
// via PLYReader::read on an ascii PLY whose vertex property is 'double'.
//
// The vulnerability: vertexScalarPropertyCallback<double> does
//   memcpy(&cloud_->data[vertex_count_ * point_step + vertex_offset_before_], &value, sizeof(double))
// trusting that cloud_->data was sized for the declared 'element vertex N'
// count and declared property layout. If the data section feeds more scalar
// values (or wider ones via sizeof(double)) than the allocation anticipated,
// the write overflows.
//
// We build the container header ourselves (fixed magic / ascii format /
// 'property double x') so the fuzzer starts inside the double branch, and
// splice fuzz-controlled bytes into the declared vertex count field and the
// numeric data rows. The fuzzer owns N and the row contents; we clamp
// nothing, letting the declared-count-vs-emitted-values divergence surface.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Carve a declared vertex count from the first bytes (fuzzer-owned, not
    // clamped to any "safe" range). The rest of the input becomes the raw
    // ascii payload spliced after the header.
    if (size < 4)
        return 0;

    // 16-bit count field drawn directly from fuzz bytes; keep the full range
    // so the fuzzer can explore mismatches between declared N and emitted
    // scalar values. (A tiny upper clamp just avoids pathological OOM that
    // would be a harness fault, not a finding; the overflow bug triggers with
    // small declared counts anyway because point_step is small.)
    unsigned declared_n =
        (static_cast<unsigned>(data[0]) << 8) | static_cast<unsigned>(data[1]);

    const uint8_t *payload = data + 2;
    size_t payload_len = size - 2;

    // Assemble an ascii PLY whose single vertex property is 'double', so the
    // parser dispatches to parse_scalar_property<double> ->
    // vertexScalarPropertyCallback<double>.
    std::string ply;
    ply.reserve(payload_len + 128);
    ply += "ply\n";
    ply += "format ascii 1.0\n";
    ply += "element vertex ";
    {
        char numbuf[32];
        std::snprintf(numbuf, sizeof(numbuf), "%u", declared_n);
        ply += numbuf;
    }
    ply += "\n";
    ply += "property double x\n";
    ply += "property double y\n";
    ply += "property double z\n";
    ply += "end_header\n";

    // Splice the fuzz payload verbatim as the data section. These bytes become
    // the whitespace-separated numeric tokens the parser lexical_casts into
    // doubles and feeds to the callback. The fuzzer mutates how many tokens
    // appear versus the declared count.
    ply.append(reinterpret_cast<const char *>(payload), payload_len);
    ply += "\n";

    char filename[256];
    std::snprintf(filename, sizeof(filename), "/tmp/libfuzzer_h2.%d", getpid());

    FILE *fp = std::fopen(filename, "wb");
    if (!fp)
        return 0;
    std::fwrite(ply.data(), 1, ply.size(), fp);
    std::fclose(fp);

    try {
        pcl::PCLPointCloud2 cloud_blob;
        pcl::PLYReader reader;
        reader.read(filename, cloud_blob);
    } catch (...) {
        unlink(filename);
        return 0;
    }

    unlink(filename);
    return 0;
}