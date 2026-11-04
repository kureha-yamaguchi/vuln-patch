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

// H9: drive PLYReader::readHeader directly (a public entry point no accepted
// harness calls), then cross-check the header-derived geometry against what
// the full read() produces. The readHeader path builds cloud.fields,
// point_step, width and height from the parsed element declarations without
// having read any vertex data yet. Downstream code assumes
//   data.size() == width * height * point_step
// and that point_step equals the sum of the field sizes. A range_grid element
// without a matching vertex element (or with inconsistent counts) violates
// that relation.

static void write_tmp(const char *path, const uint8_t *data, size_t size) {
    FILE *fp = fopen(path, "wb");
    if (!fp) return;
    if (size) fwrite(data, 1, size, fp);
    fclose(fp);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 8) return 0;

    // Build the variant container in the harness: a PLY header that declares a
    // range_grid element and (optionally) a vertex element, then splice the
    // fuzz bytes in as the body. The fixed scaffold forces the library down
    // the range_grid header-parsing branch; the fuzzer owns the counts and the
    // trailing data.
    //
    // Carve two controlling counts explicitly from the first bytes and give
    // libFuzzer the whole range (no clamping to "safe" values).
    unsigned range_m =
        (unsigned)data[0] | ((unsigned)data[1] << 8);
    unsigned vertex_n =
        (unsigned)data[2] | ((unsigned)data[3] << 8);

    // Select whether a vertex element is present at all (H9: range_grid
    // without a vertex element should leave point_step / width*height
    // inconsistent with data.size()).
    bool with_vertex = (data[4] & 1) != 0;
    bool with_obj_info = (data[4] & 2) != 0;

    const uint8_t *payload = data + 5;
    size_t payload_size = size - 5;

    std::string hdr;
    hdr += "ply\n";
    hdr += "format ascii 1.0\n";
    if (with_obj_info) {
        // obj_info num_cols/num_rows feed width/height for the organized cloud,
        // another source of the width*height vs data.size() mismatch.
        char buf[128];
        snprintf(buf, sizeof(buf), "obj_info num_cols %u\n", range_m & 0xffff);
        hdr += buf;
        snprintf(buf, sizeof(buf), "obj_info num_rows %u\n", vertex_n & 0xffff);
        hdr += buf;
    }
    if (with_vertex) {
        char buf[64];
        snprintf(buf, sizeof(buf), "element vertex %u\n", vertex_n);
        hdr += buf;
        hdr += "property float x\n";
        hdr += "property float y\n";
        hdr += "property float z\n";
    }
    {
        char buf[64];
        snprintf(buf, sizeof(buf), "element range_grid %u\n", range_m);
        hdr += buf;
        hdr += "property list uchar int vertex_indices\n";
    }
    hdr += "end_header\n";

    // Assemble the full file: header + fuzzer-controlled body.
    std::string file_contents = hdr;
    file_contents.append(reinterpret_cast<const char *>(payload), payload_size);

    char filename[256];
    snprintf(filename, sizeof(filename), "/tmp/ply_h9_%d", (int)getpid());
    write_tmp(filename, reinterpret_cast<const uint8_t *>(file_contents.data()),
              file_contents.size());

    pcl::PLYReader reader;

    // NEW ROUTE: call the readHeader public entry point first. This parses the
    // declarations only (no vertex data consumed) and populates geometry.
    pcl::PCLPointCloud2 header_cloud;
    Eigen::Vector4f origin = Eigen::Vector4f::Zero();
    Eigen::Quaternionf orientation = Eigen::Quaternionf::Identity();
    int ply_version = 0;
    int data_type = 0;
    unsigned int data_idx = 0;

    int hdr_ret = reader.readHeader(filename, header_cloud, origin, orientation,
                                    ply_version, data_type, data_idx);

    // Oracle on the header alone: a correct PLY header must yield a point_step
    // equal to the sum of its field sizes, and a non-overflowing
    // width*height*point_step. These are relations true of any correct
    // implementation; the range_grid-without-vertex variant can break them.
    if (hdr_ret >= 0) {
        unsigned long sum_fields = 0;
        for (std::size_t i = 0; i < header_cloud.fields.size(); ++i) {
            unsigned long fsize =
                (unsigned long)pcl::getFieldSize(header_cloud.fields[i].datatype);
            sum_fields += fsize * (unsigned long)header_cloud.fields[i].count;
        }
        if (!header_cloud.fields.empty() &&
            sum_fields > (unsigned long)header_cloud.point_step) {
            fprintf(stderr,
                    "[oracle:h9-point_step] sum of field sizes %lu exceeds "
                    "point_step %u\n",
                    sum_fields, header_cloud.point_step);
            std::abort();
        }
    }

    // Now drive the SAME file through the full read on a fresh cloud. On the
    // vulnerable build this reproduces the range_grid overflow; on the fixed
    // build execution continues and we can cross-check header vs full read.
    pcl::PCLPointCloud2 full_cloud;
    int read_ret = reader.read(filename, full_cloud);

    if (hdr_ret >= 0 && read_ret >= 0) {
        // Metamorphic / consistency relation: the header's declared geometry
        // must agree with the actual data buffer the full read produced.
        // Any correct implementation keeps data.size() consistent with
        // width*height*point_step.
        unsigned long expect =
            (unsigned long)full_cloud.width *
            (unsigned long)full_cloud.height *
            (unsigned long)full_cloud.point_step;
        if (full_cloud.point_step != 0 &&
            full_cloud.data.size() < expect) {
            fprintf(stderr,
                    "[oracle:h9-size] data.size()=%zu < width*height*"
                    "point_step=%lu (w=%u h=%u ps=%u)\n",
                    full_cloud.data.size(), expect, full_cloud.width,
                    full_cloud.height, full_cloud.point_step);
            std::abort();
        }
    }

    unlink(filename);
    return 0;
}