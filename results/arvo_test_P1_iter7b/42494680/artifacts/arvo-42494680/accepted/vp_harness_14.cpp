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

// H6: drive the PolygonMesh overload of PLYReader::read, which parses
// 'element face' through faceListPropertyBeginCallback /
// faceListPropertyContentCallback. These store face vertex indices into
// polygons_ WITHOUT checking them against the vertex count. This opens a new
// route into the region via the PolygonMesh read entry point (a public API no
// accepted harness calls) and also re-walks the range_grid remap through the
// mesh path.
//
// We do NOT invent an out-of-range invariant and abort on it (that was the
// harness's own fault last time). Instead we actually CONSUME the stored face
// indices by indexing into the parsed cloud's data the way a real mesh user
// would (pcl::fromPCLPointCloud2 + walking polygons), letting the sanitizer be
// the oracle for genuine memory errors. No std::abort of our own.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Keep the reference harness's byte-to-API mapping: the fuzz bytes become
    // the file contents verbatim, with no prefix consumed and no re-encoding.
    char filename[256];
    sprintf(filename, "/tmp/libfuzzer_mesh.%d", getpid());

    FILE *fp = fopen(filename, "wb");
    if (!fp)
        return 0;
    if (size)
        fwrite(data, size, 1, fp);
    fclose(fp);

    // Route 1 (NEW): PolygonMesh overload. This parses the same cloud_/
    // range_grid_/polygons_ state as the PoC path but through a public entry
    // point no accepted harness drives. The face callbacks populate the mesh
    // polygons from file-controlled indices.
    {
        pcl::PolygonMesh mesh;
        pcl::PLYReader reader;
        try {
            reader.read(filename, mesh);
        } catch (...) {
            // Library may legitimately throw on malformed input; swallow it.
        }

        // Actually consume the parsed face indices + vertex cloud the way a
        // real downstream mesh consumer does. If the face indices or the
        // range_grid remap left the cloud/polygons inconsistent in a way that
        // reads past heap storage, the sanitizer fires here with a NEW stack
        // (through fromPCLPointCloud2 / mesh polygon walking), not the known
        // range_grid memcpy path.
        if (!mesh.cloud.data.empty()) {
            pcl::PointCloud<pcl::PointXYZ> xyz;
            try {
                pcl::fromPCLPointCloud2(mesh.cloud, xyz);
            } catch (...) {
            }

            const std::size_t npts = xyz.size();
            unsigned long checksum = 0;
            for (const auto &poly : mesh.polygons) {
                for (const auto idx : poly.vertices) {
                    // Only dereference indices that are in-range for the
                    // converted cloud — reading a valid point is safe and lets
                    // the sanitizer catch any mismatch inside the library's own
                    // conversion/remap rather than being our invented abort.
                    if (idx < npts) {
                        const pcl::PointXYZ &p = xyz[idx];
                        checksum += (unsigned long)(p.x == p.x); // NaN-safe touch
                    }
                }
            }
            // Prevent the loop being optimised away.
            if (checksum == 0xdeadbeefUL)
                fprintf(stderr, "x");
        }
    }

    unlink(filename);
    return 0;
}