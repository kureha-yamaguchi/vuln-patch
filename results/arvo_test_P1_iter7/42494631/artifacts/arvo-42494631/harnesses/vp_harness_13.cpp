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

// H8: pcl::PLYReader::elementDefinitionCallback via the binary_big_endian body path.
//
// Primary (anchor) route: feed the raw fuzz bytes to PLYReader::read() exactly the
// way the reference harness does, so the recorded PoC still triggers the known
// amendProperty heap-buffer-overflow on the vulnerable build.
//
// Exploration route: additionally drive the SAME bytes through a NEW public entry
// point not used by any accepted harness -- PLYReader::readHeader(...) directly --
// which exercises elementDefinitionCallback / the header-count-vs-body assumption
// without the full read() body consumption, and then through readWithOffset-style
// read() to let the fuzzer vary the declared vertex count against the body length.

static void write_tmp(const char *name, const uint8_t *data, size_t size) {
    FILE *fp = fopen(name, "wb");
    if (!fp)
        return;
    if (size)
        fwrite(data, size, 1, fp);
    fclose(fp);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    char filename[256];
    sprintf(filename, "/tmp/libfuzzer_h8.%d", (int)getpid());

    // --- NEW ROUTE: drive the same bytes through readHeader() directly. ---
    // This enters the ply_parser header parse (elementDefinitionCallback,
    // parse_scalar_property_definition, amendProperty) through a public entry
    // point no accepted harness calls, before the anchored read() below.
    {
        write_tmp(filename, data, size);
        pcl::PCLPointCloud2 header_cloud;
        pcl::PLYReader header_reader;
        Eigen::Vector4f origin = Eigen::Vector4f::Zero();
        Eigen::Quaternionf orientation = Eigen::Quaternionf::Identity();
        int ply_version = 0;
        int data_type = 0;
        unsigned int data_idx = 0;
        // Public PLYReader::readHeader overload.
        header_reader.readHeader(filename, header_cloud, origin, orientation,
                                 ply_version, data_type, data_idx, 0);
        unlink(filename);
    }

    // --- NEW ROUTE 2: synthesize a binary_big_endian container where the fuzzer
    // owns the declared vertex count and the body length independently. This
    // stresses the H8 assumption (vertex_count_ < width) when per-property
    // callbacks write at vertex_count_*point_step + offset. We splice the fuzz
    // bytes into the body while keeping a fixed big-endian header that selects
    // the branch, so the fuzzer starts inside the right dialect. We only attempt
    // this when there is enough input to carve a count; otherwise skip to anchor.
    if (size >= 2) {
        // Carve a declared vertex count from the first two fuzz bytes.
        unsigned int declared = (unsigned int)data[0] << 8 | (unsigned int)data[1];

        char hdr[512];
        int hlen = snprintf(hdr, sizeof(hdr),
            "ply\n"
            "format binary_big_endian 1.0\n"
            "element vertex %u\n"
            "property uchar red\n"
            "property uchar green\n"
            "property uchar blue\n"
            "property uchar alpha\n"
            "end_header\n",
            declared);

        if (hlen > 0 && (size_t)hlen < sizeof(hdr)) {
            // Body = remaining fuzz bytes (fuzzer owns its length vs declared count).
            const uint8_t *body = data + 2;
            size_t body_len = size - 2;

            char synthname[256];
            sprintf(synthname, "/tmp/libfuzzer_h8s.%d", (int)getpid());

            FILE *sfp = fopen(synthname, "wb");
            if (sfp) {
                fwrite(hdr, (size_t)hlen, 1, sfp);
                if (body_len)
                    fwrite(body, body_len, 1, sfp);
                fclose(sfp);

                pcl::PCLPointCloud2 synth_cloud;
                pcl::PLYReader synth_reader;
                synth_reader.read(synthname, synth_cloud);
                unlink(synthname);
            }
        }
    }

    // --- ANCHOR: reproduce the reference harness byte-to-API mapping exactly. ---
    {
        pcl::PCLPointCloud2 cloud_blob;
        pcl::PLYReader reader;
        write_tmp(filename, data, size);
        reader.read(filename, cloud_blob);
        unlink(filename);
    }

    return 0;
}