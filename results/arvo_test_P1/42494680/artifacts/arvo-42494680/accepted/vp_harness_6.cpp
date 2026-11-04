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

// This harness drives the SAME PLY bytes into the reader region, but via a
// DIFFERENT public entry point than the reference harness: PLYReader::read()
// into a pcl::PolygonMesh (the mesh overload) rather than the bare
// PCLPointCloud2 overload. That path builds the point cloud and additionally
// constructs face/polygon data, exercising a distinct call sequence into
// pcl::PLYReader internals. We also exercise readHeader() directly to probe
// the header-parsing phase in isolation, which no accepted harness calls.
//
// Root cause under study: PLYReader::read sizes an internal vector<unsigned
// char> from header-declared element/property counts and then reads past it
// when the actual data stream is shorter / inconsistent. Any public entry that
// trusts the same header counts is a sibling route.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    char filename[256];
    sprintf(filename, "/tmp/libfuzzer_mesh.%d", getpid());

    FILE *fp = fopen(filename, "wb");
    if (!fp)
        return 0;
    fwrite(data, size, 1, fp);
    fclose(fp);

    // --- Route 1: header-only parse via the public readHeader() entry point ---
    // This touches the PLYReader header-parsing machinery that decides the
    // element counts later used to size the data vector. Driving the bytes
    // through here first means that on a FIXED build (where the overflow is
    // gone) the fuzzer gets to explore header edge cases independently.
    {
        pcl::PLYReader header_reader;
        pcl::PCLPointCloud2 header_blob;
        Eigen::Vector4f origin = Eigen::Vector4f::Zero();
        Eigen::Quaternionf orientation = Eigen::Quaternionf::Identity();
        int ply_version = 0;
        int data_type = 0;
        unsigned int data_idx = 0;
        // readHeader is a public member of PLYReader (declared in ply_io.h).
        header_reader.readHeader(filename, header_blob, origin, orientation,
                                 ply_version, data_type, data_idx);
    }

    // --- Route 2: full read into a PolygonMesh (distinct public overload) ---
    // PLYReader::read(const std::string&, pcl::PolygonMesh&, int) is a sibling
    // entry point into the same region; it internally invokes the same
    // cloud-reading code path that the recorded PoC exercises, but additionally
    // assembles polygon/face structures, a route the reference harness never
    // takes.
    {
        pcl::PLYReader mesh_reader;
        pcl::PolygonMesh mesh;
        mesh_reader.read(filename, mesh);

        // Metamorphic/consistency oracle: the number of per-point cloud entries
        // implied by the mesh's cloud blob must match its declared dimensions.
        // A correct reader never produces a cloud whose byte buffer disagrees
        // with width*height*point_step. This catches a fix that merely clamped
        // the overflow but left the blob internally inconsistent.
        const pcl::PCLPointCloud2 &c = mesh.cloud;
        if (c.point_step != 0) {
            std::uint64_t expected =
                static_cast<std::uint64_t>(c.width) *
                static_cast<std::uint64_t>(c.height) *
                static_cast<std::uint64_t>(c.point_step);
            if (!c.data.empty() && expected != 0 &&
                c.data.size() < expected) {
                fprintf(stderr,
                        "[oracle:blob-size] cloud.data.size()=%zu < "
                        "width*height*point_step=%llu\n",
                        c.data.size(),
                        static_cast<unsigned long long>(expected));
                std::abort();
            }
        }
    }

    unlink(filename);
    return 0;
}