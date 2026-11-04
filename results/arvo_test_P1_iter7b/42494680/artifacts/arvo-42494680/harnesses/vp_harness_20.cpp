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
#include <unistd.h>

#include <Eigen/Geometry>

// H9: pcl::PLYReader::readHeader
//
// Route not taken by the reference harness or earlier harnesses:
//   call PLYReader::readHeader(...) directly to build cloud.fields,
//   point_step, width/height from the parsed declarations, then run
//   the full read() on the SAME file. readHeader trusts that
//   point_step equals the sum of field sizes and that width*height
//   matches the eventual data size. We also ADD an oracle: after a
//   successful header parse, the invariant width*height*point_step
//   must equal cloud.data.size() once read() returns, OR the read
//   must have reported failure. A fix that only bounds the vertex
//   index in the range_grid memcpy leaves this header/size relation
//   untouched.
//
// Container built in the harness: a range_grid dialect scaffold,
// with the counts and the first vertex_indices value carved from
// the fuzz bytes and left unclamped so the fuzzer can drive the
// controlling fields across their whole range.

static void init_once() {
    static bool done = false;
    if (!done) {
        done = true;
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    init_once();

    if (size < 4)
        return 0;

    // Carve controlling fields explicitly from the fuzz bytes.
    //   vcount  : declared vertex element count (sizes cloud_->data)
    //   rcount  : declared range_grid element count
    //   ridx    : first vertex index pushed into a range_grid cell
    unsigned vcount = (unsigned)data[0];
    unsigned rcount = (unsigned)data[1];
    unsigned ridx   = (unsigned)data[2] | ((unsigned)data[3] << 8);

    const uint8_t *payload = data + 4;
    size_t payload_size = size - 4;

    // Build the range_grid dialect container. The header is fixed so
    // the library takes the range_grid / readHeader branch; the
    // declared counts and the first index value are spliced in from
    // the fuzz bytes. The remaining fuzz bytes are appended as free
    // body so mutations can reshape the ascii element data.
    char header[512];
    int hn = snprintf(header, sizeof(header),
        "ply\n"
        "format ascii 1.0\n"
        "element vertex %u\n"
        "property float x\n"
        "property float y\n"
        "property float z\n"
        "element range_grid %u\n"
        "property list uchar int vertex_indices\n"
        "end_header\n"
        "1 %u\n",
        vcount, rcount, ridx);
    if (hn < 0)
        return 0;

    size_t total = (size_t)hn + payload_size;
    char *buf = (char *)malloc(total + 1);
    if (!buf)
        return 0;
    memcpy(buf, header, (size_t)hn);
    if (payload_size)
        memcpy(buf + hn, payload, payload_size);
    buf[total] = '\0';

    char filename[256];
    sprintf(filename, "/tmp/libfuzzer_h9.%d", getpid());
    FILE *fp = fopen(filename, "wb");
    if (!fp) {
        free(buf);
        return 0;
    }
    fwrite(buf, 1, total, fp);
    fclose(fp);
    free(buf);

    // --- NEW ROUTE: drive the file through readHeader() directly. ---
    pcl::PLYReader reader;
    pcl::PCLPointCloud2 hdr_cloud;
    Eigen::Vector4f origin = Eigen::Vector4f::Zero();
    Eigen::Quaternionf orientation = Eigen::Quaternionf::Identity();
    int ply_version = 0;
    int data_type = 0;
    unsigned int data_idx = 0;

    int hres = reader.readHeader(filename, hdr_cloud, origin, orientation,
                                 ply_version, data_type, data_idx);

    // Remember what the header advertised BEFORE any body processing.
    bool header_ok = (hres >= 0);
    std::uint32_t hdr_point_step = hdr_cloud.point_step;
    std::uint32_t hdr_width = hdr_cloud.width;
    std::uint32_t hdr_height = hdr_cloud.height;

    // Oracle A (header internal consistency): point_step must be at
    // least the sum of declared field sizes. readHeader builds both
    // from the same declarations, so a mismatch means the header-side
    // accounting disagrees with itself.
    if (header_ok) {
        std::uint64_t fields_span = 0;
        for (const auto &f : hdr_cloud.fields) {
            // sizeof the field datatype times count
            std::uint64_t elem = 0;
            switch (f.datatype) {
                case pcl::PCLPointField::INT8:
                case pcl::PCLPointField::UINT8:   elem = 1; break;
                case pcl::PCLPointField::INT16:
                case pcl::PCLPointField::UINT16:  elem = 2; break;
                case pcl::PCLPointField::INT32:
                case pcl::PCLPointField::UINT32:
                case pcl::PCLPointField::FLOAT32: elem = 4; break;
                case pcl::PCLPointField::FLOAT64: elem = 8; break;
                default: elem = 0; break;
            }
            std::uint64_t end = (std::uint64_t)f.offset + elem * (std::uint64_t)f.count;
            if (end > fields_span)
                fields_span = end;
        }
        if (hdr_point_step != 0 && fields_span > (std::uint64_t)hdr_point_step) {
            fprintf(stderr,
                "[oracle:h9-fieldspan] field span %llu exceeds point_step %u\n",
                (unsigned long long)fields_span, (unsigned)hdr_point_step);
            std::abort();
        }
    }

    // --- Then run the full read() on the SAME file (the anchored
    //     call that reaches pcl::PLYReader::read). On the vulnerable
    //     build this reproduces the range_grid overflow; on the fixed
    //     build it completes and the oracle below gets to run. ---
    pcl::PLYReader reader2;
    pcl::PCLPointCloud2 cloud_blob;
    int rres = reader2.read(filename, cloud_blob);

    unlink(filename);

    // Oracle B (header-vs-data size relation): if read() succeeded,
    // the amount of data it produced must match the organized-cloud
    // geometry it reported. This is the assumption the range_grid
    // post-processing relies on and that a symptom-only fix may not
    // restore. Only assert when read claimed success.
    if (rres >= 0) {
        std::uint64_t expect =
            (std::uint64_t)cloud_blob.width *
            (std::uint64_t)cloud_blob.height *
            (std::uint64_t)cloud_blob.point_step;
        if (cloud_blob.point_step != 0 &&
            expect != (std::uint64_t)cloud_blob.data.size()) {
            fprintf(stderr,
                "[oracle:h9-sizemismatch] width*height*point_step=%llu "
                "but data.size()=%zu (hdr w=%u h=%u ps=%u)\n",
                (unsigned long long)expect,
                cloud_blob.data.size(),
                (unsigned)hdr_width, (unsigned)hdr_height,
                (unsigned)hdr_point_step);
            std::abort();
        }
    }

    return 0;
}