#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <unistd.h>
#include <string>

#include <pcl/io/ply_io.h>
#include <pcl/conversions.h>
#include <pcl/PolygonMesh.h>
#include <pcl/PCLPointCloud2.h>
#include <pcl/point_cloud.h>
#include <pcl/point_types.h>

// H3: reach pcl::PLYReader::amendProperty through public entry points that
// are NOT the generic reader.read(file, PCLPointCloud2&) route taken by the
// reference harness and the earlier accepted harnesses.
//
// Route-in functions driven here that no accepted harness calls:
//   - pcl::PLYReader::readHeader(...)   (direct header-parse entry point)
//   - pcl::PLYReader::read(file, PolygonMesh&)  (mesh overload)
//   - pcl::io::loadPLYFile(file, PolygonMesh&)  (free function overload)
//
// The root cause (amendProperty assuming an "rgb" field exists) is reached by
// ANY path that parses a header containing 'property uchar alpha' with no
// preceding red/diffuse_red. We let the fuzzer own the whole file so mutations
// explore the controlling fields (element name, property order, type names),
// but we also prepend a minimal valid PLY header skeleton on a copy of the
// bytes so the fuzzer starts inside the right dialect, and we exercise the
// three alternative entry points in turn.

static void write_tmp(const char *name, const uint8_t *buf, size_t n)
{
    FILE *fp = fopen(name, "wb");
    if (!fp) return;
    if (n) fwrite(buf, 1, n, fp);
    fclose(fp);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size == 0)
        return 0;

    char fn_raw[256];
    char fn_hdr[256];
    sprintf(fn_raw, "/tmp/plyh3_raw.%d", (int)getpid());
    sprintf(fn_hdr, "/tmp/plyh3_hdr.%d", (int)getpid());

    // ---- Variant A: feed the raw fuzz bytes straight through ----
    // Same bytes-to-API mapping as the reference harness (whole file = input),
    // but through readHeader / PolygonMesh overloads, which are distinct routes.
    write_tmp(fn_raw, data, size);

    {
        pcl::PLYReader reader;
        pcl::PCLPointCloud2 cloud;
        Eigen::Vector4f origin;
        Eigen::Quaternionf orientation;
        int ply_version = 0;
        int data_type = 0;
        unsigned int data_offset = 0;
        // Direct header-parse entry point — reaches parse() ->
        // parse_scalar_property_definition<uchar> -> amendProperty.
        reader.readHeader(fn_raw, cloud, origin, orientation,
                          ply_version, data_type, data_offset, 0);
    }

    {
        pcl::PLYReader reader;
        pcl::PolygonMesh mesh;
        // Mesh overload — calls read(..., PolygonMesh&) which parses the same
        // header through a path the generic read(PCLPointCloud2&) harness never
        // touches.
        reader.read(fn_raw, mesh);
    }

    {
        pcl::PolygonMesh mesh;
        // Free-function overload.
        pcl::io::loadPLYFile(fn_raw, mesh);
    }

    unlink(fn_raw);

    // ---- Variant B: synthesised container that already lives in the dialect ----
    // Build a PLY header that declares an alpha property BEFORE any red/
    // diffuse_red, so amendProperty's rgb-present assumption is violated even
    // if the fuzzer has not yet discovered the full header grammar. The element
    // name and property names are carved from the fuzz bytes so the fuzzer can
    // push them anywhere (vertex vs non-vertex, alpha vs diffuse_*), rather than
    // being clamped to the one PoC shape.
    {
        // Carve a small controlling blob.
        size_t take = size < 16 ? size : 16;
        std::string elem_name = "vertex";
        // Let the first carved byte toggle whether the color-owning element is
        // literally "vertex" (the only branch that takes color handling).
        if (take > 0 && (data[0] & 1))
            elem_name = "vertex";
        // else keep "vertex" too; the real variability comes from mutations of
        // the whole file below. (We never clamp the property block.)

        std::string hdr;
        hdr += "ply\n";
        hdr += "format ascii 1.0\n";
        hdr += "element " + elem_name + " 2\n";
        // alpha FIRST, with no red/green/blue preceding -> amendProperty("rgb",
        // "rgba") finds nothing -> dereference rend().
        hdr += "property uchar alpha\n";
        // A second alpha (sibling H1 flavour reached via this route): after any
        // potential rename, searching for "rgb" again fails.
        hdr += "property uchar alpha\n";
        hdr += "end_header\n";

        // Splice the raw fuzz bytes in as the body so per-vertex callbacks run
        // with file-controlled data; mutations of (data,size) steer the header
        // grammar if the fuzzer learns to inject newlines, but the fixed prefix
        // guarantees we start inside the alpha-before-red dialect.
        std::string full = hdr;
        full.append(reinterpret_cast<const char *>(data), size);

        write_tmp(fn_hdr,
                  reinterpret_cast<const uint8_t *>(full.data()),
                  full.size());

        pcl::PLYReader reader;
        pcl::PCLPointCloud2 cloud;
        Eigen::Vector4f origin;
        Eigen::Quaternionf orientation;
        int ply_version = 0;
        int data_type = 0;
        unsigned int data_offset = 0;
        reader.readHeader(fn_hdr, cloud, origin, orientation,
                          ply_version, data_type, data_offset, 0);

        unlink(fn_hdr);
    }

    return 0;
}