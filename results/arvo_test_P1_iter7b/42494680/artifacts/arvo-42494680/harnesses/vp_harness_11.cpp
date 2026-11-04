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
#include <string>
#include <unistd.h>

// H6: drive the PolygonMesh overload of PLYReader::read, which parses an
// 'element face' with a 'property list ... vertex_indices'. Those face
// indices are stored into polygons_ without being validated against the
// vertex count, then consumed by mesh users. We reach the same
// trust-the-file-index assumption as the range_grid remap, but through the
// mesh entry point and face callbacks (faceListPropertyBeginCallback /
// faceListPropertyContentCallback) that no accepted harness exercises.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    char filename[256];
    sprintf(filename, "/tmp/libfuzzer_mesh.%d", getpid());

    FILE *fp = fopen(filename, "wb");
    if (!fp)
        return 0;
    // The PoC bytes-to-API mapping is "the file content IS (data,size)".
    // Keep that anchor: write the fuzz bytes verbatim as the PLY file so the
    // recorded PoC still drives the parser, but route it through the mesh
    // overload instead of the PCLPointCloud2 overload.
    if (size)
        fwrite(data, 1, size, fp);
    fclose(fp);

    const std::string path(filename);

    // --- New route 1: PolygonMesh overload (H6 anchor) ---------------------
    // This parses vertex + face elements into cloud_/polygons_ and performs
    // the same range_grid remap + face index storage. Face vertex_indices are
    // taken straight from the file.
    {
        pcl::PolygonMesh mesh;
        pcl::PLYReader reader;
        int res = -1;
        try {
            res = reader.read(path, mesh);
        } catch (...) {
            res = -1;
        }

        // Drive the parsed face indices: dereference every polygon vertex into
        // the mesh's own cloud. A correct reader must not leave face indices
        // that point outside the stored vertex block. We verify the relation
        // the library implicitly assumes (and the root cause violates): every
        // stored face index is < number of vertices. Report disagreement as an
        // oracle so a fix that merely suppresses the range_grid overflow but
        // leaves face indices unvalidated is still caught.
        if (res >= 0) {
            // number of vertices actually stored
            const std::size_t width  = mesh.cloud.width;
            const std::size_t height = mesh.cloud.height;
            const std::size_t point_step = mesh.cloud.point_step;
            std::size_t n_vertices = 0;
            if (point_step > 0)
                n_vertices = mesh.cloud.data.size() / point_step;
            else
                n_vertices = width * height;

            for (const auto &poly : mesh.polygons) {
                for (const std::uint32_t idx : poly.vertices) {
                    if (static_cast<std::size_t>(idx) >= n_vertices) {
                        fprintf(stderr,
                                "[oracle:H6-face-index] face vertex index %u "
                                ">= stored vertex count %zu\n",
                                idx, n_vertices);
                        std::abort();
                    }
                }
            }
        }
    }

    // --- New route 2: re-parse as PCLPointCloud2 (anchor reproduction) -----
    // Running the same bytes through the blob overload after the mesh route
    // means that on the FIXED build (where the mesh path no longer crashes)
    // the whole harness still exercises both entry points from the same seed.
    {
        pcl::PCLPointCloud2 cloud_blob;
        pcl::PLYReader reader;
        try {
            reader.read(path, cloud_blob);
        } catch (...) {
        }
    }

    unlink(filename);
    return 0;
}