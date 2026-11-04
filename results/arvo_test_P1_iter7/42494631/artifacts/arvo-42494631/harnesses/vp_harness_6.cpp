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

// H5: pcl::PLYReader::vertexColorCallback — partial color set (no red/diffuse_red).
//
// Root cause: the vertex color/alpha definition path assumes an "rgb" field was
// already appended (by an earlier red/diffuse_red property). If green/blue (or
// alpha) are declared without red, no rgb field exists, yet the color callbacks
// still memcpy at rgb_offset_before_, and amendProperty's reverse search runs
// off rend(). We build a PLY header that declares green/blue BUT NOT red,
// splicing fuzz bytes into the element count, the property-order region and the
// body so libFuzzer can explore the partial-color dialect.
//
// New route: instead of the generic reader.read() path of the reference harness,
// we drive the header through PLYReader::readHeader() (a region entry point not
// exercised by the accepted set) FIRST, then run the full read(). readHeader
// calls parse() -> parse_scalar_property_definition<uchar> -> the color/alpha
// branch, reaching the same region along a path the fix placed in read() would
// miss.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Carve a vertex count from the first bytes — give libFuzzer the whole range.
    // Keep it textual but file-controlled so counts can be absurd.
    unsigned vcount = 0;
    if (size >= 4) {
        vcount = (unsigned)data[0] | ((unsigned)data[1] << 8);
    } else {
        vcount = 2;
    }

    // One controlling byte selects which partial-color combination we emit.
    // This lets the fuzzer flip between the dialects that all share the
    // "rgb field must already exist" assumption.
    uint8_t mode = size ? data[size - 1] : 0;

    std::string header;
    header += "ply\n";
    header += "format ascii 1.0\n";

    char buf[64];
    std::snprintf(buf, sizeof(buf), "element vertex %u\n", vcount);
    header += buf;

    // Build the color property list WITHOUT a red/diffuse_red anchor.
    switch (mode & 0x7) {
        case 0:
            // green + blue, no red
            header += "property uchar green\n";
            header += "property uchar blue\n";
            break;
        case 1:
            // blue only
            header += "property uchar blue\n";
            break;
        case 2:
            // green only
            header += "property uchar green\n";
            break;
        case 3:
            // alpha with no rgb anchor at all
            header += "property uchar alpha\n";
            break;
        case 4:
            // diffuse_green + diffuse_blue, no diffuse_red
            header += "property uchar diffuse_green\n";
            header += "property uchar diffuse_blue\n";
            break;
        case 5:
            // green/blue then alpha — alpha branch with no rgb
            header += "property uchar green\n";
            header += "property uchar blue\n";
            header += "property uchar alpha\n";
            break;
        case 6:
            // a non-color scalar before the partial color set
            header += "property float x\n";
            header += "property uchar green\n";
            header += "property uchar blue\n";
            break;
        default:
            header += "property uchar green\n";
            header += "property uchar blue\n";
            header += "property uchar alpha\n";
            break;
    }

    header += "end_header\n";

    // Append a body. The fuzzer owns the remaining bytes verbatim (minus the
    // few we consumed for the count); this feeds per-vertex color callbacks
    // that write at rgb_offset_before_ for each of the declared vertices.
    std::string content = header;
    if (size > 4) {
        content.append(reinterpret_cast<const char *>(data + 4), size - 4);
    }
    // Ensure at least some ascii numeric body so vertex callbacks fire even
    // when the fuzz tail is empty.
    content += "\n1 2\n3 4\n5 6\n";

    char filename[256];
    std::snprintf(filename, sizeof(filename), "/tmp/libfuzzer_h5.%d", (int)getpid());

    FILE *fp = std::fopen(filename, "wb");
    if (!fp)
        return 0;
    std::fwrite(content.data(), 1, content.size(), fp);
    std::fclose(fp);

    // --- NEW ROUTE: drive the header through readHeader() first. ---
    {
        pcl::PLYReader reader;
        pcl::PCLPointCloud2 cloud;
        Eigen::Vector4f origin = Eigen::Vector4f::Zero();
        Eigen::Quaternionf orientation = Eigen::Quaternionf::Identity();
        int ply_version = 0;
        int data_type = 0;
        unsigned int data_idx = 0;
        // This calls parse() -> parse_scalar_property_definition<uchar> ->
        // the color/alpha definition branch, which performs the rgb lookup /
        // amendProperty for partial color sets.
        reader.readHeader(std::string(filename), cloud, origin, orientation,
                          ply_version, data_type, data_idx, 0);
    }

    // --- Then run the full read(), exercising the per-vertex color callbacks
    //     that memcpy at rgb_offset_before_ even without an rgb anchor. ---
    {
        pcl::PLYReader reader;
        pcl::PCLPointCloud2 cloud_blob;
        reader.read(std::string(filename), cloud_blob);
    }

    unlink(filename);
    return 0;
}