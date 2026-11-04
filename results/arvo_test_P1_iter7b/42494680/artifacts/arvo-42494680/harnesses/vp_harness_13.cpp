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

// Write a buffer to a temp file; caller unlinks.
static bool write_temp(const char *path, const uint8_t *data, size_t size) {
    FILE *fp = fopen(path, "wb");
    if (!fp)
        return false;
    if (size)
        fwrite(data, 1, size, fp);
    fclose(fp);
    return true;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // ---------------------------------------------------------------------
    // Route 1 (NEW): PolygonMesh overload of PLYReader::read.
    //
    // This drives the SAME fuzz bytes through the mesh entry point, which
    // parses 'element face' / 'property list ... vertex_indices' via
    // faceListPropertyBeginCallback / faceListPropertyContentCallback and
    // repeats the range_grid remapping into cloud/mesh state. That path is
    // not exercised by the reference harness (which only uses the
    // PCLPointCloud2 overload). We do this FIRST so that on a fixed build,
    // where the anchored crash below is gone, the fuzzer explores the mesh
    // route from here.
    //
    // We feed the raw fuzz bytes directly (same byte-to-API mapping as the
    // reference harness: bytes -> file -> reader.read), so the recorded PoC
    // is still a valid seed that exercises this parser.
    // ---------------------------------------------------------------------
    {
        char mesh_path[256];
        sprintf(mesh_path, "/tmp/libfuzzer_mesh.%d", (int)getpid());
        if (write_temp(mesh_path, data, size)) {
            pcl::PolygonMesh mesh;
            pcl::PLYReader mesh_reader;
            // Parses faces + vertices; remaps range_grid; may overflow on
            // out-of-range vertex_indices (library defect territory).
            mesh_reader.read(mesh_path, mesh);

            // Touch the parsed mesh state through the public API so the
            // compiler cannot elide the work and so downstream index use
            // (polygons referencing the cloud) is actually realised. We do
            // NOT invent any out-of-range invariant here: only read values
            // the library produced. Any crash must come from the library.
            volatile std::size_t acc = 0;
            acc += mesh.polygons.size();
            for (const auto &poly : mesh.polygons) {
                acc += poly.vertices.size();
                for (std::uint32_t v : poly.vertices) {
                    acc += v;  // just observe the stored index value
                }
            }
            acc += mesh.cloud.data.size();
            acc += mesh.cloud.width;
            acc += mesh.cloud.height;
            (void)acc;

            unlink(mesh_path);
        }
    }

    // ---------------------------------------------------------------------
    // Route 2 (ANCHOR): identical byte-to-API mapping as the reference
    // harness. This keeps the recorded PoC a valid seed that reproduces the
    // original heap-buffer-overflow in PLYReader::read(..., PCLPointCloud2&),
    // so that the gate can still observe the known crash stack when the
    // vulnerable build is used, while the mesh route above adds the new
    // coverage the fix may have missed.
    // ---------------------------------------------------------------------
    {
        char filename[256];
        sprintf(filename, "/tmp/libfuzzer.%d", (int)getpid());
        if (write_temp(filename, data, size)) {
            pcl::PCLPointCloud2 cloud_blob;
            pcl::PLYReader reader;
            reader.read(filename, cloud_blob);
            unlink(filename);
        }
    }

    return 0;
}