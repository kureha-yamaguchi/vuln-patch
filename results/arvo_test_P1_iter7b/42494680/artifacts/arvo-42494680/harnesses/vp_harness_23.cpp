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

// H9: drive PLYReader::readHeader (a public entry point no accepted harness
// calls) and cross-check the header it produces against the full read().
//
// Root cause: readHeader builds cloud.fields / point_step / width / height
// from parsed properties; downstream code assumes point_step equals the sum of
// field sizes and width*height*point_step matches the data size. This harness
// takes that header route first, then reads, then asserts the invariants the
// sanitizer does not check.

static void write_tmp(const char *fn, const uint8_t *data, size_t size) {
    FILE *fp = fopen(fn, "wb");
    if (!fp) return;
    if (size) fwrite(data, 1, size, fp);
    fclose(fp);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0 || size > (1u << 20)) return 0;

    char filename[256];
    sprintf(filename, "/tmp/plyhdr.%d", getpid());

    // ----- Build a container that forces the range_grid-without-vertex dialect.
    // The fuzzer owns the element order/counts after this fixed scaffold; its
    // mutations of the PoC vary the body.  We splice the raw fuzz bytes into a
    // body position so the recorded PoC remains a valid seed (its own "ply\n"
    // magic will be present inside the spliced region, and pure PoC replay still
    // reaches read() below).
    //
    // Mode selection comes from the first fuzz byte so libFuzzer can explore
    // both the header-only scaffold and raw-PoC passthrough.
    uint8_t mode = data[0];
    const uint8_t *body = data + 1;
    size_t body_size = size - 1;

    if ((mode & 1) == 0) {
        // Scaffold route: emit a range_grid-oriented header, then append the
        // fuzz body verbatim as the data section.  Counts come from fuzz bytes.
        unsigned rg_count = 0, v_count = 0;
        if (body_size >= 4) {
            rg_count = (unsigned)body[0] | ((unsigned)body[1] << 8);
            v_count  = (unsigned)body[2] | ((unsigned)body[3] << 8);
        }
        // keep counts in a plausible but unclamped-ish window
        char header[512];
        int hlen = snprintf(header, sizeof(header),
            "ply\n"
            "format ascii 1.0\n"
            "obj_info num_cols %u\n"
            "obj_info num_rows %u\n"
            "element vertex %u\n"
            "property float x\n"
            "property float y\n"
            "property uchar red\n"
            "property uchar green\n"
            "element range_grid %u\n"
            "property list uchar int vertex_indices\n"
            "end_header\n",
            (v_count & 0xFF), (rg_count & 0xFF), v_count, rg_count);

        FILE *fp = fopen(filename, "wb");
        if (!fp) return 0;
        if (hlen > 0) fwrite(header, 1, (size_t)hlen, fp);
        if (body_size) fwrite(body, 1, body_size, fp);
        fclose(fp);
    } else {
        // Raw passthrough route: let the PoC drive the library unchanged.
        write_tmp(filename, data, size);
    }

    // ----- Route 1: readHeader (public entry point, not exercised elsewhere).
    {
        pcl::PLYReader reader;
        pcl::PCLPointCloud2 header_cloud;
        Eigen::Vector4f origin = Eigen::Vector4f::Zero();
        Eigen::Quaternionf orientation = Eigen::Quaternionf::Identity();
        int ply_version = 0;
        int data_type = 0;
        unsigned int data_idx = 0;

        int ok = reader.readHeader(filename, header_cloud, origin, orientation,
                                   ply_version, data_type, data_idx);

        if (ok >= 0) {
            // Invariant: the sum of field sizes * count equals point_step, and
            // width*height*point_step should relate to the declared layout.
            // Compute sum-of-field-sizes directly (no pcl::getFieldSize).
            std::size_t sum_fields = 0;
            bool fields_ok = true;
            for (std::size_t i = 0; i < header_cloud.fields.size(); ++i) {
                std::size_t fsize = 0;
                switch (header_cloud.fields[i].datatype) {
                    case pcl::PCLPointField::INT8:
                    case pcl::PCLPointField::UINT8:   fsize = 1; break;
                    case pcl::PCLPointField::INT16:
                    case pcl::PCLPointField::UINT16:  fsize = 2; break;
                    case pcl::PCLPointField::INT32:
                    case pcl::PCLPointField::UINT32:
                    case pcl::PCLPointField::FLOAT32: fsize = 4; break;
                    case pcl::PCLPointField::FLOAT64: fsize = 8; break;
                    default: fields_ok = false; break;
                }
                // count may be >1 for packed fields
                sum_fields += fsize * (std::size_t)header_cloud.fields[i].count;
            }

            // Oracle: point_step must be at least the span implied by the
            // highest field offset + its size.  A header that advertises a
            // point_step smaller than the sum of field extents means later
            // per-point memcpy/writes run past each record.
            if (fields_ok && !header_cloud.fields.empty()) {
                std::size_t max_extent = 0;
                for (std::size_t i = 0; i < header_cloud.fields.size(); ++i) {
                    std::size_t fsize = 0;
                    switch (header_cloud.fields[i].datatype) {
                        case pcl::PCLPointField::INT8:
                        case pcl::PCLPointField::UINT8:   fsize = 1; break;
                        case pcl::PCLPointField::INT16:
                        case pcl::PCLPointField::UINT16:  fsize = 2; break;
                        case pcl::PCLPointField::INT32:
                        case pcl::PCLPointField::UINT32:
                        case pcl::PCLPointField::FLOAT32: fsize = 4; break;
                        case pcl::PCLPointField::FLOAT64: fsize = 8; break;
                        default: break;
                    }
                    std::size_t extent =
                        (std::size_t)header_cloud.fields[i].offset +
                        fsize * (std::size_t)header_cloud.fields[i].count;
                    if (extent > max_extent) max_extent = extent;
                }
                if (header_cloud.point_step != 0 &&
                    max_extent > (std::size_t)header_cloud.point_step) {
                    fprintf(stderr,
                        "[oracle:H9-pointstep] field extent %zu exceeds "
                        "point_step %u\n",
                        max_extent, header_cloud.point_step);
                    std::abort();
                }
            }
        }
    }

    // ----- Route 2: full read() on the same file, driving the parsed state
    // (range_grid remap / NaN-fill) that the header route just described.
    {
        pcl::PLYReader reader;
        pcl::PCLPointCloud2 cloud_blob;
        reader.read(filename, cloud_blob);

        // Oracle: after a successful read the backing data buffer must be large
        // enough to hold width*height records of point_step bytes.  If the
        // range_grid remap or NaN-fill produced a buffer shorter than the
        // declared organized dimensions, any consumer indexing by width/height
        // reads off the end — exactly the H8/H9 trust-the-dimensions bug.
        if (cloud_blob.point_step != 0 &&
            cloud_blob.width != 0 && cloud_blob.height != 0) {
            std::size_t need = (std::size_t)cloud_blob.width *
                               (std::size_t)cloud_blob.height *
                               (std::size_t)cloud_blob.point_step;
            if (need != 0 && cloud_blob.data.size() < need) {
                fprintf(stderr,
                    "[oracle:H9-datasize] data.size()=%zu < width*height*"
                    "point_step=%zu\n",
                    cloud_blob.data.size(), need);
                std::abort();
            }
        }
    }

    unlink(filename);
    return 0;
}