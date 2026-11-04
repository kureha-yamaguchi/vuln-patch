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

// H5: drive pcl::io::ply::ply_parser::parse (const std::string& filename) directly.
// PLYReader::readMesh / readHeader delegate to PLYReader::parse which delegates
// to ply_parser::parse. We open a NEW ROUTE by calling readHeader() (not read())
// and by building the PLY container ourselves so the fuzzer starts inside the
// right dialect, with the controlling fields (declared vertex count and property
// layout) carved from fuzz bytes and left completely to libFuzzer's range.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Carve a few controlling fields up front; give the fuzzer the whole range.
    // We do NOT clamp the declared vertex count: that is the exact mismatch
    // the root cause depends on.
    //
    // Layout of our carve:
    //   byte 0..3  : declared vertex count (little endian, used verbatim)
    //   byte 4     : selects property scalar type token
    //   byte 5..   : raw data payload spliced into the PLY body
    if (size < 8)
        return 0;

    uint32_t declared_count =
        (uint32_t)data[0] | ((uint32_t)data[1] << 8) |
        ((uint32_t)data[2] << 16) | ((uint32_t)data[3] << 24);

    static const char *type_tokens[] = {
        "float32", "float64", "int32", "uint32",
        "int8", "uint8", "int16", "uint16"
    };
    const char *type_tok = type_tokens[data[4] & 7];

    const uint8_t *payload = data + 5;
    size_t payload_len = size - 5;

    // Build a PLY ascii header where the declared vertex count is fuzzer-owned
    // and mismatched against the actual number of scalar values in the body.
    std::string ply;
    ply += "ply\n";
    ply += "format ascii 1.0\n";
    ply += "element vertex ";
    {
        char numbuf[32];
        snprintf(numbuf, sizeof(numbuf), "%u", declared_count);
        ply += numbuf;
    }
    ply += "\n";
    // A few properties of the carved scalar type: point_step and
    // vertex_offset_before_ all derive from these declarations.
    ply += "property "; ply += type_tok; ply += " x\n";
    ply += "property "; ply += type_tok; ply += " y\n";
    ply += "property "; ply += type_tok; ply += " z\n";
    ply += "end_header\n";

    // Splice the raw fuzz payload into the data section verbatim so the
    // fuzzer's mutations drive how many scalar values are actually fed to the
    // parser (which may exceed the declared count -> overflow in the callback).
    ply.append(reinterpret_cast<const char *>(payload), payload_len);

    // Write to a temp file (ply_parser::parse / PLYReader::parse take a filename).
    char filename[256];
    snprintf(filename, sizeof(filename), "/tmp/libfuzzer_h5.%d", (int)getpid());
    FILE *fp = fopen(filename, "wb");
    if (!fp)
        return 0;
    fwrite(ply.data(), 1, ply.size(), fp);
    fclose(fp);

    // NEW ROUTE: call readHeader() with full Eigen/out-param scaffolding rather
    // than the generic read(). This exercises PLYReader::parse -> ply_parser::parse
    // directly for H5, a public entry point no accepted harness calls.
    try {
        pcl::PCLPointCloud2 cloud;
        Eigen::Vector4f origin = Eigen::Vector4f::Zero();
        Eigen::Quaternionf orientation = Eigen::Quaternionf::Identity();
        int ply_version = 0;
        int data_type = 0;
        unsigned int data_idx = 0;

        pcl::PLYReader reader;
        reader.readHeader(filename, cloud, origin, orientation,
                          ply_version, data_type, data_idx, 0);
    } catch (...) {
        unlink(filename);
        return 0;
    }

    unlink(filename);
    return 0;
}