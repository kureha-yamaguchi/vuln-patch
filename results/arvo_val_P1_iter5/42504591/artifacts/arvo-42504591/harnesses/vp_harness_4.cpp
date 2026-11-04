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

// H3: drive PLYReader::read through a big-endian binary PLY header whose
// 'element vertex K' count is inconsistent with the actual payload, so the
// binary_big_endian branch of parse_scalar_property<float> keeps invoking
// vertexScalarPropertyCallback<float> and overflows cloud_->data.
//
// We synthesise the container (magic / format binary_big_endian / element /
// property / end_header) in the harness and carve the vertex count K and the
// big-endian float payload from the fuzz bytes. This opens a NEW ROUTE:
// the binary big-endian swap_byte_order path, distinct from the ascii PoC.
//
// We ALSO still feed the raw (data,size) bytes to reader.read() exactly the
// way the reference harness does, so the recorded ascii PoC remains a valid
// seed and anchors the region.

static void write_tmp_and_read(const uint8_t *buf, size_t len)
{
    char filename[256];
    sprintf(filename, "/tmp/libfuzzer_h3.%d", getpid());

    FILE *fp = fopen(filename, "wb");
    if (!fp)
        return;
    if (len)
        fwrite(buf, len, 1, fp);
    fclose(fp);

    pcl::PCLPointCloud2 cloud_blob;
    pcl::PLYReader reader;
    reader.read(filename, cloud_blob);

    unlink(filename);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 4)
        return 0;

    // --- Route 1 (NEW): big-endian binary PLY constructed in-harness. ---
    // Carve the vertex count K from the first 4 bytes; give libFuzzer the
    // whole range (no clamping to "safe" values) so an inconsistent count
    // vs. payload drives the overflow in the binary_big_endian branch.
    uint32_t K = (uint32_t)data[0] | ((uint32_t)data[1] << 8) |
                 ((uint32_t)data[2] << 16) | ((uint32_t)data[3] << 24);

    // The rest of the fuzz bytes become the big-endian float payload body.
    const uint8_t *payload = data + 4;
    size_t payload_len = size - 4;

    {
        std::string ply;
        ply += "ply\n";
        ply += "format binary_big_endian 1.0\n";
        ply += "element vertex ";
        ply += std::to_string((unsigned long)K);
        ply += "\n";
        ply += "property float x\n";
        ply += "property float y\n";
        ply += "property float z\n";
        ply += "end_header\n";

        std::string full = ply;
        full.append(reinterpret_cast<const char *>(payload), payload_len);

        write_tmp_and_read(reinterpret_cast<const uint8_t *>(full.data()),
                           full.size());
    }

    // --- Route 2 (ANCHOR): feed the raw bytes exactly like the reference
    // harness, preserving the PoC's bytes-to-API mapping so the seed stays
    // valid and the ascii float32 region remains reachable. ---
    write_tmp_and_read(data, size);

    return 0;
}