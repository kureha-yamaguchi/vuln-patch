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

#include <Eigen/Core>
#include <Eigen/Geometry>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Carve the input exactly as the reference harness does: the raw bytes are
    // the PLY file content. No re-encoding, no length prefix.
    if (size == 0)
        return 0;

    char filename[256];
    sprintf(filename, "/tmp/libfuzzer_hdr.%d", getpid());

    FILE *fp = fopen(filename, "wb");
    if (!fp)
        return 0;
    fwrite(data, size, 1, fp);
    fclose(fp);

    // Route #1 (NEW): drive the same bytes through the public readHeader entry
    // point directly, rather than through PLYReader::read. readHeader runs
    // parse() -> ply_parser::parse() -> parse_scalar_property<float>() ->
    // vertexScalarPropertyCallback<float>(), which is the region the root cause
    // lives in. This is a different public entry point than any accepted
    // harness uses.
    {
        pcl::PLYReader reader;
        pcl::PCLPointCloud2 cloud;
        Eigen::Vector4f origin = Eigen::Vector4f::Zero();
        Eigen::Quaternionf orientation = Eigen::Quaternionf::Identity();
        int ply_version = 0;
        int data_type = 0;
        unsigned int data_idx = 0;
        const int offset = 0;

        int ret_hdr = reader.readHeader(filename, cloud, origin, orientation,
                                        ply_version, data_type, data_idx,
                                        offset);

        // Metamorphic / consistency oracle:
        // readHeader parses the header and (for ASCII vertex data living in the
        // header stream) may already have populated cloud. A full read() on the
        // SAME bytes must agree on the declared vertex width if the header was
        // accepted. Any correct implementation that reports success from
        // readHeader must not later disagree about the structural width in a way
        // that implies an out-of-range buffer was written during header parse.
        if (ret_hdr == 0) {
            std::uint32_t width_hdr = cloud.width;
            std::uint32_t height_hdr = cloud.height;
            std::uint32_t point_step = cloud.point_step;

            // Sanity relation true of any correct implementation:
            // if a non-empty point layout was declared, data_size must be able
            // to hold the declared grid. A violation here means the parser
            // populated metadata inconsistent with the buffer it allocated,
            // which is the same assumption the vulnerable callback relies on.
            if (point_step != 0 && width_hdr != 0 && height_hdr != 0) {
                // Expected minimum bytes for one full row/grid.
                std::uint64_t expected =
                    static_cast<std::uint64_t>(width_hdr) *
                    static_cast<std::uint64_t>(height_hdr) *
                    static_cast<std::uint64_t>(point_step);
                std::uint64_t have = cloud.data.size();
                if (have != 0 && have < expected) {
                    fprintf(stderr,
                            "[oracle:hdr_buf_undersized] data.size=%llu < "
                            "width*height*point_step=%llu\n",
                            (unsigned long long)have,
                            (unsigned long long)expected);
                    std::abort();
                }
            }
        }
    }

    // Route #2: full read on the same bytes, to let mutations explore the
    // remainder of the pipeline after readHeader (read body parsing). This runs
    // on the fixed build (where the header route no longer crashes) and keeps
    // the same bytes-to-API mapping as the seed PoC.
    {
        pcl::PLYReader reader;
        pcl::PCLPointCloud2 cloud_blob;
        reader.read(filename, cloud_blob);
    }

    unlink(filename);
    return 0;
}