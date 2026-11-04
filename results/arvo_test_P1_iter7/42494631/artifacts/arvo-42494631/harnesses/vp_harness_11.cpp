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

// H8: pcl::PLYReader::elementDefinitionCallback
//
// Root cause family: PLY header-derived state (vertex count, field layout,
// point_step/offsets) is trusted when later per-vertex binary callbacks write
// into cloud_->data.  This harness opens a NEW ROUTE into the touched region
// via pcl::PLYReader::readHeader (not called by any accepted harness) and the
// PolygonMesh read() entry point, driving the SAME PoC bytes deeper and, when
// the header parses, following the binary_big_endian body path.
//
// We preserve the reference harness's byte-to-API mapping EXACTLY for the
// anchor: write (data,size) verbatim to a temp file and feed it to
// reader.read(filename, cloud_blob).  Everything else runs around that anchor.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    char filename[256];
    sprintf(filename, "/tmp/libfuzzer_ply_h8.%d", getpid());

    // ---- NEW ROUTE 1: readHeader on the verbatim PoC bytes ----------------
    // readHeader() is a public entry point that no accepted harness calls.
    // It drives parse() -> parse_scalar_property_definition -> amendProperty
    // and elementDefinitionCallback, sizing cloud_->data from the trusted
    // vertex count, without executing the body.  This exercises the header
    // branch (H8's definition stage) on the same bytes the fuzzer mutates.
    {
        FILE *fp = fopen(filename, "wb");
        if (fp) {
            fwrite(data, size, 1, fp);
            fclose(fp);

            pcl::PCLPointCloud2 hdr_cloud;
            pcl::PLYReader hdr_reader;
            Eigen::Vector4f origin = Eigen::Vector4f::Zero();
            Eigen::Quaternionf orientation = Eigen::Quaternionf::Identity();
            int file_version = 0;
            int data_type = 0;
            unsigned int data_idx = 0;
            hdr_reader.readHeader(filename, hdr_cloud, origin, orientation,
                                  file_version, data_type, data_idx, 0);
            unlink(filename);
        }
    }

    // ---- NEW ROUTE 2: force the binary_big_endian dialect -----------------
    // Build a container that makes the library take the binary_big_endian body
    // branch regardless of the PoC's own format line, and splice the fuzz
    // bytes into the vertex count + body.  The fuzzer owns the count and the
    // body length, so the per-vertex callbacks can see vertex_count_ that does
    // not match the body size (H8's trusted-count assumption).
    {
        // Carve a vertex count directly from the fuzz bytes (unclamped).
        unsigned int vcount = 0;
        if (size >= 4) {
            vcount = (unsigned int)data[0]
                   | ((unsigned int)data[1] << 8)
                   | ((unsigned int)data[2] << 16)
                   | ((unsigned int)data[3] << 24);
        } else {
            vcount = (unsigned int)data[0];
        }

        char header[512];
        int hn = snprintf(header, sizeof(header),
            "ply\n"
            "format binary_big_endian 1.0\n"
            "element vertex %u\n"
            "property uchar red\n"
            "property uchar green\n"
            "property uchar blue\n"
            "property uchar alpha\n"
            "property float x\n"
            "property float y\n"
            "property float z\n"
            "end_header\n",
            vcount);

        if (hn > 0 && hn < (int)sizeof(header)) {
            FILE *fp = fopen(filename, "wb");
            if (fp) {
                fwrite(header, 1, (size_t)hn, fp);
                // Body: the raw fuzz bytes (minus the 4 consumed for count).
                const uint8_t *body = (size >= 4) ? data + 4 : data;
                size_t body_len = (size >= 4) ? size - 4 : 0;
                if (body_len)
                    fwrite(body, 1, body_len, fp);
                fclose(fp);

                pcl::PCLPointCloud2 cloud_blob;
                pcl::PLYReader reader;
                reader.read(filename, cloud_blob);
                unlink(filename);
            }
        }
    }

    // ---- ANCHOR: reference mapping, verbatim PoC bytes --------------------
    // Identical byte-to-API path as the reference harness so the seeded PoC
    // reproduces the known header-stage crash on the vulnerable build.  Driven
    // last so that on the FIXED build (crash gone) the new routes above have
    // already run and the fuzzer explores from there.
    {
        FILE *fp = fopen(filename, "wb");
        if (!fp)
            return 0;
        fwrite(data, size, 1, fp);
        fclose(fp);

        pcl::PCLPointCloud2 cloud_blob;
        pcl::PLYReader reader;
        reader.read(filename, cloud_blob);
        unlink(filename);
    }

    return 0;
}