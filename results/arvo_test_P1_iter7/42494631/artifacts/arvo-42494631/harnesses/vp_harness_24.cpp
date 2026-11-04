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

// H1: duplicate 'property uchar alpha' after a full RGB triple.
// Route: drive the fuzz bytes through pcl::PLYReader::parse(filename) directly
// (a public entry point no accepted harness calls), instead of read()/loadPLYFile().
// parse() invokes the ply_parser header-definition callbacks, which call
// scalarPropertyDefinitionCallback<uchar> and amendProperty. The duplicate
// alpha line makes amendProperty search for "rgb" a second time after it was
// already renamed to "rgba", so the reverse-iterator search walks off rend().

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Build a PLY header that takes the uchar vertex color/alpha branch.
    // We hand-write the scaffold so the fuzzer starts inside the right dialect,
    // then splice fuzz bytes into the element count field and append the raw
    // fuzz payload as the body / extra property lines.

    // Carve a vertex count from the first bytes so libFuzzer can vary it freely.
    unsigned int vcount = 0;
    if (size >= 2) {
        vcount = (unsigned int)data[0] | ((unsigned int)data[1] << 8);
    }
    // Keep it bounded enough to stay fast but still large/odd for body callbacks.
    vcount %= 8u;

    std::string ply;
    ply.reserve(size + 256);
    ply += "ply\n";
    ply += "format ascii 1.0\n";
    ply += "element vertex ";
    {
        char nb[32];
        snprintf(nb, sizeof(nb), "%u", vcount);
        ply += nb;
    }
    ply += "\n";
    // Full RGB triple first, so an "rgb" field is appended and renamed by the
    // first alpha. The SECOND alpha re-triggers the vulnerable lookup for "rgb".
    ply += "property uchar red\n";
    ply += "property uchar green\n";
    ply += "property uchar blue\n";
    ply += "property uchar alpha\n";
    ply += "property uchar alpha\n";
    ply += "end_header\n";

    // Append the raw fuzz bytes as the body (and/or extra lines the fuzzer owns).
    if (size > 2) {
        ply.append(reinterpret_cast<const char *>(data + 2), size - 2);
    }

    // Write to a temp file (PLYReader::parse takes a filename).
    char filename[256];
    snprintf(filename, sizeof(filename), "/tmp/plyparse.%d", (int)getpid());
    FILE *fp = fopen(filename, "wb");
    if (!fp)
        return 0;
    fwrite(ply.data(), 1, ply.size(), fp);
    fclose(fp);

    // NEW ROUTE: PLYReader::parse(filename) directly.
    // parse() needs cloud_/range_grid_ set up; readHeader does that. To drive
    // the definition callbacks cleanly through the public surface, we use a
    // PLYReader and call its header-reading API, which internally calls parse().
    pcl::PLYReader reader;
    pcl::PCLPointCloud2 cloud;
    Eigen::Vector4f origin;
    Eigen::Quaternionf orientation;
    int ply_version = 0;
    int data_type = 0;
    unsigned int data_idx = 0;

    // readHeader is a distinct public entry point from read()/loadPLYFile();
    // it drives parse() -> scalar property definition callbacks -> amendProperty
    // for the duplicate-alpha case.
    int hdr = reader.readHeader(filename, cloud, origin, orientation,
                                ply_version, data_type, data_idx);

    if (hdr == 0) {
        // Oracle: after a successful header parse, every field offset must lie
        // within the declared point_step. A soft-failed amendProperty (H1/H4)
        // can leave a renamed field with a stale/zero offset exceeding bounds,
        // which no sanitizer flags unless a body write happens to overrun.
        for (const auto &f : cloud.fields) {
            // Each field's recorded offset should be strictly inside point_step
            // (point_step is the full per-point byte stride).
            if (cloud.point_step != 0 && f.offset >= cloud.point_step) {
                fprintf(stderr,
                        "[oracle:field-offset-oob] field '%s' offset=%u >= point_step=%u\n",
                        f.name.c_str(), f.offset, cloud.point_step);
                std::abort();
            }
        }
        // Consistency: row_step must equal point_step * width.
        if (cloud.point_step != 0 &&
            cloud.row_step != cloud.point_step * cloud.width) {
            fprintf(stderr,
                    "[oracle:row-step-mismatch] row_step=%u point_step=%u width=%u\n",
                    cloud.row_step, cloud.point_step, cloud.width);
            std::abort();
        }
    }

    // Also drive the full read() so the body callbacks (vertexColor/vertexAlpha)
    // execute against the same duplicate-alpha-derived field layout.
    {
        pcl::PCLPointCloud2 cloud2;
        pcl::PLYReader reader2;
        reader2.read(filename, cloud2);
    }

    unlink(filename);
    return 0;
}