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

// H6: duplicate / re-declared 'element vertex'.
// Route: build a PLY header that declares 'element vertex' twice with
// different counts (both counts owned by the fuzzer), then splice the fuzz
// bytes as the vertex body. Drive it through a DIFFERENT public entry point
// than the reference harness: PLYReader::read() into a typed PointCloud via
// the templated overload, plus a post-read consistency oracle that checks an
// invariant any correct implementation must preserve.

static std::string g_tmp;

static const char *tmp_name() {
    if (g_tmp.empty()) {
        char buf[256];
        snprintf(buf, sizeof(buf), "/tmp/ply_h6_fuzz.%d", (int)getpid());
        g_tmp = buf;
    }
    return g_tmp.c_str();
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Carve two vertex counts from the first bytes; give the fuzzer the full
    // range (no clamping) so it can make the two declarations disagree.
    uint32_t count1 = 1;
    uint32_t count2 = 9;
    const uint8_t *body = data;
    size_t body_len = size;

    if (size >= 8) {
        memcpy(&count1, data, 4);
        memcpy(&count2, data + 4, 4);
        body = data + 8;
        body_len = size - 8;
    }

    // Build the H6 variant container: header with TWO 'element vertex' lines
    // (different counts), each with a float property, then the body = fuzz
    // bytes spliced in verbatim (preserving the reference byte-to-API mapping
    // for the trailing payload).
    std::string content;
    content.reserve(body_len + 160);
    content += "ply\n";
    content += "format ascii 1.0\n";
    content += "element vertex ";
    content += std::to_string(count1);
    content += "\n";
    content += "property float x\n";
    content += "property float y\n";
    content += "property float z\n";
    content += "element vertex ";
    content += std::to_string(count2);
    content += "\n";
    content += "property float x\n";
    content += "property float y\n";
    content += "property float z\n";
    content += "end_header\n";
    content.append(reinterpret_cast<const char *>(body), body_len);

    const char *fn = tmp_name();
    FILE *fp = fopen(fn, "wb");
    if (!fp)
        return 0;
    fwrite(content.data(), 1, content.size(), fp);
    fclose(fp);

    // NEW ROUTE 1: typed-cloud public entry point (templated PLYReader::read),
    // which no accepted harness exercises (they use the PCLPointCloud2 form).
    {
        pcl::PointCloud<pcl::PointXYZ> cloud_xyz;
        pcl::PLYReader reader;
        reader.read(fn, cloud_xyz);
    }

    // NEW ROUTE 2 + ORACLE: blob read, then verify the buffer-size invariant
    // that the root cause violates. Any correct implementation must size
    // cloud.data to exactly point_step * width * height. A duplicate / mismatched
    // 'element vertex' that leaves vertex writes outrunning the allocation (the
    // H6 hazard) shows up here as an inconsistency even if ASan did not fire.
    {
        pcl::PCLPointCloud2 blob;
        pcl::PLYReader reader;
        int ret = reader.read(fn, blob);
        if (ret == 0) {
            // Only check when the reader claims success.
            std::uint64_t expected =
                static_cast<std::uint64_t>(blob.point_step) *
                static_cast<std::uint64_t>(blob.width) *
                static_cast<std::uint64_t>(blob.height);
            if (blob.point_step != 0 && expected != blob.data.size()) {
                fprintf(stderr,
                        "[oracle:ply-data-size] point_step*width*height=%llu "
                        "but data.size()=%zu (width=%u height=%u point_step=%u)\n",
                        (unsigned long long)expected, blob.data.size(),
                        blob.width, blob.height, blob.point_step);
                std::abort();
            }
            // row_step must also match point_step * width for a consistent layout.
            std::uint64_t expected_row =
                static_cast<std::uint64_t>(blob.point_step) *
                static_cast<std::uint64_t>(blob.width);
            if (blob.point_step != 0 && expected_row != blob.row_step) {
                fprintf(stderr,
                        "[oracle:ply-row-step] point_step*width=%llu but "
                        "row_step=%u\n",
                        (unsigned long long)expected_row, blob.row_step);
                std::abort();
            }
        }
    }

    unlink(fn);
    return 0;
}