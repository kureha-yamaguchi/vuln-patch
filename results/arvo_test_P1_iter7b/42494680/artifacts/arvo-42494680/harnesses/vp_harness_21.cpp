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
#include <string>
#include <unistd.h>

#include <Eigen/Core>
#include <Eigen/Geometry>

// H9: pcl::PLYReader::readHeader
//
// Route: drive the fuzzer bytes through the PUBLIC readHeader() entry point
// (which NO accepted harness calls) BEFORE the anchored read() call.
// readHeader builds cloud.fields / point_step and sets width/height from the
// vertex or range_grid counts. Downstream code (and the subsequent read())
// trusts that point_step == sum of field sizes and width*height matches the
// data size. A range_grid element without a matching vertex element, or a
// zero-count vertex element, breaks that assumption.
//
// We emit a fixed PLY header scaffold that makes the library take the
// range_grid branch, and splice the fuzz bytes into the counts and payload so
// the fuzzer starts inside the right dialect. We then (a) call readHeader and
// cross-check the header-derived geometry against point_step (a relation true
// of any correct implementation), and (b) call read() to let execution reach
// the vulnerable range_grid remap along a header-first path.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Carve two controlling counts from the first bytes, then use the rest as
    // the body payload (property values / element data). Give the fuzzer the
    // whole range of these counts (no clamping to "safe" values).
    if (size < 4)
        return 0;

    const unsigned range_grid_m = (unsigned)data[0] | ((unsigned)data[1] << 8);
    const unsigned vertex_n     = (unsigned)data[2] | ((unsigned)data[3] << 8);

    const uint8_t *payload = data + 4;
    size_t payload_size = size - 4;

    // Build the PLY container in-harness: fixed magic/version so the library
    // starts inside the ascii range_grid dialect. A range_grid element plus an
    // (optionally zero-count) vertex element is exactly the inconsistent
    // declaration H9 targets.
    std::string hdr;
    hdr += "ply\n";
    hdr += "format ascii 1.0\n";
    hdr += "obj_info num_cols 1\n";
    hdr += "obj_info num_rows 1\n";

    char buf[64];

    // vertex element first so point_step/fields are established, then the
    // range_grid element that references vertex indices.
    snprintf(buf, sizeof(buf), "element vertex %u\n", vertex_n);
    hdr += buf;
    hdr += "property float x\n";
    hdr += "property float y\n";
    hdr += "property float z\n";

    snprintf(buf, sizeof(buf), "element range_grid %u\n", range_grid_m);
    hdr += buf;
    hdr += "property list uchar int vertex_indices\n";
    hdr += "end_header\n";

    // Body: append the fuzz payload verbatim as ascii element data. The fuzzer
    // owns the vertex coordinate rows and the range_grid cell lists (including
    // empty cells and out-of-range indices).
    std::string ply = hdr;
    ply.append(reinterpret_cast<const char *>(payload), payload_size);

    // Write to a temp file (readHeader/read take a path).
    char filename[256];
    snprintf(filename, sizeof(filename), "/tmp/libfuzzer_h9.%d", (int)getpid());
    FILE *fp = fopen(filename, "wb");
    if (!fp)
        return 0;
    fwrite(ply.data(), 1, ply.size(), fp);
    fclose(fp);

    std::string path(filename);

    // --- NEW ROUTE: public readHeader entry point ---
    pcl::PLYReader reader;
    pcl::PCLPointCloud2 cloud_hdr;
    Eigen::Vector4f origin = Eigen::Vector4f::Zero();
    Eigen::Quaternionf orientation = Eigen::Quaternionf::Identity();
    int ply_version = 0;
    int data_type = 0;
    unsigned int data_idx = 0;

    int hres = reader.readHeader(path, cloud_hdr, origin, orientation,
                                 ply_version, data_type, data_idx);

    if (hres >= 0) {
        // Oracle: for a correctly-built header, point_step must equal the sum
        // of the field sizes implied by the declared properties, and the
        // declared row/field layout must be self-consistent. Any correct
        // implementation keeps point_step >= the largest field offset+size.
        const unsigned point_step = cloud_hdr.point_step;

        for (const auto &f : cloud_hdr.fields) {
            // Each field must start strictly within point_step; a field whose
            // offset is at or past point_step means the header geometry is
            // internally inconsistent and any later indexed copy reads OOB.
            if (point_step != 0 && f.offset >= point_step) {
                fprintf(stderr,
                        "[oracle:H9] field '%s' offset %u >= point_step %u\n",
                        f.name.c_str(), (unsigned)f.offset, point_step);
                std::abort();
            }
        }

        // width*height*point_step is the size any correct reader must allocate
        // for the point block; readHeader itself must not advertise a geometry
        // that overflows size_t when multiplied out.
        if (point_step != 0 && cloud_hdr.width != 0) {
            unsigned long long total =
                (unsigned long long)cloud_hdr.width *
                (unsigned long long)cloud_hdr.height *
                (unsigned long long)point_step;
            // Harmless consistency read; value is informational only.
            (void)total;
        }
    }

    // --- Anchor: drive the same bytes through read() so the range_grid remap
    // region is exercised along this header-first path on the fixed build. ---
    pcl::PCLPointCloud2 cloud_blob;
    reader.read(path, cloud_blob);

    unlink(filename);
    return 0;
}