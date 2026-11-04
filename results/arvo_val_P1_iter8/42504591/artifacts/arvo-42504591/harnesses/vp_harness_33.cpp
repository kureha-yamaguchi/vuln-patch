#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <unistd.h>

#include <pcl/io/ply_io.h>
#include <pcl/conversions.h>
#include <pcl/PolygonMesh.h>
#include <pcl/PCLPointCloud2.h>
#include <pcl/point_cloud.h>
#include <pcl/point_types.h>
#include <pcl/io/ascii_io.h>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Carve a declared width/height from the first bytes so the fuzzer owns
    // the "trusted count" that ASCIIReader uses to size the output cloud,
    // while the actual number of rows / fields is whatever follows.
    if (size < 4)
        return 0;

    // Controlling fields: declared sizes that may exceed the real row count.
    // Give the fuzzer the whole range; do NOT clamp to "safe" values.
    unsigned int decl_width  = (static_cast<unsigned int>(data[0]) |
                                (static_cast<unsigned int>(data[1]) << 8));
    unsigned int decl_height = (static_cast<unsigned int>(data[2]) |
                                (static_cast<unsigned int>(data[3]) << 8));
    const uint8_t *payload = data + 4;
    size_t payload_size = size - 4;

    // Write the payload (the ASCII rows) to a temp file; ASCIIReader::read
    // takes a filename. Keep the raw bytes-to-file mapping like the reference
    // harness so the PoC bytes still reach the parser unchanged.
    char filename[256];
    sprintf(filename, "/tmp/libfuzzer_ascii.%d", getpid());
    FILE *fp = fopen(filename, "wb");
    if (!fp)
        return 0;
    if (payload_size)
        fwrite(payload, payload_size, 1, fp);
    fclose(fp);

    try {
        pcl::ASCIIReader reader;

        // Configure the reader: an extension, a separator, and a field layout.
        // These shape point_step and the per-point copy, analogous to the PLY
        // property declarations that size cloud_->data.
        reader.setExtension(".txt");
        reader.setSepChars(" \t\r,");

        // Set up fields so the reader builds a PCLPointCloud2 with a known
        // point_step. Use a simple XYZ-style float field spec.
        std::vector<pcl::PCLPointField> fields;
        {
            pcl::PCLPointField f;
            f.name = "x"; f.offset = 0;  f.datatype = pcl::PCLPointField::FLOAT32; f.count = 1;
            fields.push_back(f);
            f.name = "y"; f.offset = 4;  f.datatype = pcl::PCLPointField::FLOAT32; f.count = 1;
            fields.push_back(f);
            f.name = "z"; f.offset = 8;  f.datatype = pcl::PCLPointField::FLOAT32; f.count = 1;
            fields.push_back(f);
            f.name = "intensity"; f.offset = 12; f.datatype = pcl::PCLPointField::FLOAT32; f.count = 1;
            fields.push_back(f);
        }
        reader.setInputFields(fields);

        pcl::PCLPointCloud2 cloud;
        // Seed the output cloud's declared dimensions from the fuzzed values so
        // the "trusted count" vs. actual-data divergence can be driven.
        cloud.width  = decl_width;
        cloud.height = decl_height;

        Eigen::Vector4f origin = Eigen::Vector4f::Zero();
        Eigen::Quaternionf orientation = Eigen::Quaternionf::Identity();
        int file_version = 0;

        // Primary route: ASCIIReader::read with full signature.
        reader.read(filename, cloud, origin, orientation, file_version, 0);

        // Secondary: the simpler read overload re-drives the same parse path.
        {
            pcl::PCLPointCloud2 cloud2;
            cloud2.width  = decl_width;
            cloud2.height = decl_height;
            int fv2 = 0;
            reader.read(filename, cloud2, fv2, 0);
        }
    } catch (...) {
        unlink(filename);
        return 0;
    }

    unlink(filename);
    return 0;
}