#include <pcl/io/ply_io.h>
#include <pcl/conversions.h>
#include <pcl/PolygonMesh.h>
#include <pcl/PCLPointCloud2.h>
#include <pcl/point_cloud.h>
#include <pcl/point_types.h>

#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <unistd.h>

static void writeLittleEndian32(FILE* fp, std::uint32_t value) {
    const unsigned char bytes[4] = {
        static_cast<unsigned char>(value),
        static_cast<unsigned char>(value >> 8),
        static_cast<unsigned char>(value >> 16),
        static_cast<unsigned char>(value >> 24)
    };
    fwrite(bytes, sizeof(bytes), 1, fp);
}

static std::uint32_t inputWord(const uint8_t* data, size_t size,
                               size_t offset) {
    std::uint32_t value = 0;
    for (unsigned i = 0; i < 4; ++i)
        value |= std::uint32_t(data[(offset + i) % size]) << (8 * i);
    return value;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 16)
        return 0;

    char filename[256];
    snprintf(filename, sizeof(filename), "/tmp/libfuzzer.%d", getpid());

    // Construct a complete little-endian PLY so mutations reach the
    // range-grid remapping path without having to preserve a PLY header.
    const unsigned vertexCount = 1 + (data[4] & 7);
    const unsigned columns = 1 + (data[5] & 3);
    const unsigned rows = 1 + (data[6] & 3);
    const unsigned gridCount = columns * rows;
    const bool intensity = (data[7] & 1) != 0;
    const bool scalar = (data[7] & 2) != 0;
    const size_t recordSize = 12 + (intensity ? 1 : 0) +
                              (scalar ? 8 : 0);

    FILE* fp = fopen(filename, "wb");
    if (!fp)
        return 0;

    fprintf(fp,
            "ply\n"
            "format binary_little_endian 1.0\n"
            "obj_info num_cols %u\n"
            "obj_info num_rows %u\n"
            "element vertex %u\n"
            "property float x\n"
            "property float y\n"
            "property float z\n",
            columns, rows, vertexCount);
    if (intensity)
        fputs("property uchar intensity\n", fp);
    if (scalar)
        fputs("property double scalar\n", fp);
    fprintf(fp,
            "element range_grid %u\n"
            "property list uchar int vertex_indices\n"
            "end_header\n",
            gridCount);

    for (unsigned vertex = 0; vertex < vertexCount; ++vertex) {
        unsigned char record[21];
        for (size_t byte = 0; byte < recordSize; ++byte)
            record[byte] = data[(16 + vertex * recordSize + byte) % size];
        fwrite(record, recordSize, 1, fp);
    }

    for (unsigned cell = 0; cell < gridCount; ++cell) {
        const unsigned char listCount =
            static_cast<unsigned char>(1 + (data[(8 + cell) % size] & 1));
        fwrite(&listCount, 1, 1, fp);

        for (unsigned entry = 0; entry < listCount; ++entry) {
            // The first reference crosses the declared vertex boundary.
            // Other references retain the full, unmasked 32-bit input range.
            const std::uint32_t index =
                (cell == 0 && entry == 0)
                    ? std::uint32_t(vertexCount + (data[0] & 7))
                    : inputWord(data, size, 4 * (cell + entry));
            writeLittleEndian32(fp, index);
        }
    }
    fclose(fp);

    try {
        pcl::PLYReader reader;
        pcl::PCLPointCloud2 cloud;
        reader.read(filename, cloud);
    } catch (...) {
        // Malformed mutations may be rejected by the reader.
    }

    // Preserve the reference target's verbatim bytes-to-file mapping for
    // the recorded PoC and mutations of it.
    fp = fopen(filename, "wb");
    if (fp) {
        fwrite(data, size, 1, fp);
        fclose(fp);
        try {
            pcl::PLYReader reader;
            pcl::PCLPointCloud2 cloud;
            reader.read(filename, cloud);
        } catch (...) {
        }
    }

    unlink(filename);
    return 0;
}