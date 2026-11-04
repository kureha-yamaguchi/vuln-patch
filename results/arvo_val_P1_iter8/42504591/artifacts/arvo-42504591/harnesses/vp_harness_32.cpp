#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>
#include <unistd.h>

#include <pcl/io/ply_io.h>
#include <pcl/conversions.h>
#include <pcl/PolygonMesh.h>
#include <pcl/PCLPointCloud2.h>
#include <pcl/point_cloud.h>
#include <pcl/point_types.h>

#include <pcl/io/ascii_io.h>

// H8: pcl::ASCIIReader::read
//
// Root cause under test: a reader sizes its per-point output buffer from a
// header/field declaration, then fills per-point data trusting that the number
// of values actually present in the data matches the declared dimensions. If
// the data section contains more rows/values than the layout implies (or the
// declared point layout disagrees with what is read), the fill writes past the
// allocation. ASCIIReader is a sibling consumer of the same assumption, reached
// through a different public entry point (setInputFields / read) than the PLY
// crash site. We drive the ASCII dialect directly and let the fuzzer vary the
// row count and field widths freely.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 4)
        return 0;

    // Carve two controlling values from the first bytes:
    //  - number of declared fields in the configured point layout (1..32)
    //  - a NaN/sep-handling wildcard byte (unused directly but widens search)
    // Give libFuzzer the full range for the field count; do NOT clamp to a
    // "safe" value that would always match the data width.
    unsigned fieldCount = (static_cast<unsigned>(data[0]) % 32u) + 1u;
    char sepByte = static_cast<char>(data[1]);
    // Only accept plausible separators; otherwise default to space. Keep the
    // byte in play so mutations can flip between whitespace and comma dialects.
    char separator = ' ';
    if (sepByte == ',' || sepByte == '\t' || sepByte == ';' || sepByte == ' ')
        separator = sepByte;

    const uint8_t *payload = data + 2;
    size_t payloadLen = size - 2;

    // Write the fuzz payload verbatim as the ASCII data file. The payload bytes
    // are the rows (whitespace/newline separated numbers); the fuzzer owns the
    // row count and per-field widths, which is exactly the declared-count vs
    // actual-data mismatch we want to exercise.
    char filename[256];
    snprintf(filename, sizeof(filename), "/tmp/libfuzzer_ascii.%d", getpid());

    FILE *fp = fopen(filename, "wb");
    if (!fp)
        return 0;
    if (payloadLen)
        fwrite(payload, 1, payloadLen, fp);
    fclose(fp);

    pcl::PCLPointCloud2 cloud_blob;
    Eigen::Vector4f origin = Eigen::Vector4f::Zero();
    Eigen::Quaternionf orientation = Eigen::Quaternionf::Identity();
    int file_version = 0;

    try {
        pcl::ASCIIReader reader;

        // Configure the reader's declared point layout. Build a sensor-field
        // layout from fieldCount XYZ-like float fields. This is the "header"
        // the reader trusts to size its per-point buffer; the data file may not
        // supply matching widths, which drives the sibling of the memcpy
        // overflow.
        std::vector<pcl::PCLPointField> fields;
        fields.reserve(fieldCount);
        unsigned offset = 0;
        for (unsigned i = 0; i < fieldCount; ++i) {
            pcl::PCLPointField f;
            char name[8];
            snprintf(name, sizeof(name), "f%u", i);
            f.name = name;
            f.offset = offset;
            f.datatype = pcl::PCLPointField::FLOAT32;
            f.count = 1;
            fields.push_back(f);
            offset += 4;
        }

        reader.setInputFields(fields);
        reader.setSepChars(std::string(1, separator));
        // Accept any extension; .txt matches the file we wrote.
        reader.setExtension(".txt");

        // The anchored call: ASCIIReader fills a PCLPointCloud2 from the ASCII
        // rows, trusting the declared field layout for the per-point write.
        reader.read(filename, cloud_blob, origin, orientation, file_version);
    } catch (...) {
        unlink(filename);
        return 0;
    }

    unlink(filename);
    return 0;
}