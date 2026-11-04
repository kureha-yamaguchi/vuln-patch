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

// H1: drive PLYReader::read through a vertex element that declares a
// 'property list uchar float' member. The first vertex fixes point_step
// and the in-point offset from its (small) list; later vertices with a
// larger list size make vertexListPropertyContentCallback memcpy past the
// end of cloud_->data. We build the right PLY dialect container in the
// harness and let the fuzzer own the per-vertex list counts/values.
//
// To keep the recorded scalar-only PoC a valid seed (it crashes the
// reference harness through PLYReader::read on a plain file), we ALSO run
// the raw fuzz bytes verbatim through PLYReader::read first. That preserves
// the exact byte-to-API mapping of the reference harness, then we explore
// the new list-property route.

static void write_file(const char *fn, const void *buf, size_t n) {
  FILE *fp = fopen(fn, "wb");
  if (!fp) return;
  if (n) fwrite(buf, n, 1, fp);
  fclose(fp);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  char fn_raw[256];
  char fn_list[256];
  int pid = (int)getpid();
  sprintf(fn_raw,  "/tmp/libfuzzer_raw.%d",  pid);
  sprintf(fn_list, "/tmp/libfuzzer_list.%d", pid);

  // ---- Route 0 (anchor): feed the fuzz bytes verbatim, exactly as the
  //      reference harness does, so the recorded PoC still triggers. ----
  {
    write_file(fn_raw, data, size);
    pcl::PCLPointCloud2 cloud_blob;
    pcl::PLYReader reader;
    reader.read(fn_raw, cloud_blob);
    unlink(fn_raw);
  }

  // ---- Route 1 (H1): list-property vertex element. The fuzz bytes become
  //      the ASCII body; vertex 0 gets a small list, later vertices get
  //      fuzzer-controlled (potentially huge) list counts. ----
  {
    // Header forces the list-property dialect.
    static const char header[] =
        "ply\n"
        "format ascii 1.0\n"
        "element vertex 4\n"
        "property list uchar float f\n"
        "end_header\n";

    std::string ply;
    ply.reserve(sizeof(header) + size + 256);
    ply.append(header, sizeof(header) - 1);

    // Vertex 0: deliberately a small list, so the resize fixes point_step
    // from this small layout. "1 0\n" => count=1, one float value.
    ply.append("1 0\n");

    // Remaining vertices: derive list counts and values from the fuzz bytes.
    // Carve one count byte then that many float values per vertex line.
    size_t pos = 0;
    int vertices_emitted = 1; // already emitted vertex 0
    const int max_vertices = 3; // element vertex 4 total
    while (pos < size && vertices_emitted < max_vertices) {
      unsigned int count = data[pos++]; // 0..255: fuzzer owns it, unclamped
      char numbuf[32];
      snprintf(numbuf, sizeof(numbuf), "%u", count);
      ply.append(numbuf);
      for (unsigned int i = 0; i < count; ++i) {
        // Each value: a float literal drawn from the bytes, else 0.
        if (pos < size) {
          int v = (int)data[pos++];
          snprintf(numbuf, sizeof(numbuf), " %d.0", v);
          ply.append(numbuf);
        } else {
          ply.append(" 0.0");
        }
      }
      ply.push_back('\n');
      ++vertices_emitted;
    }
    // Pad any missing vertex lines with empty lists so the body is complete.
    while (vertices_emitted < max_vertices) {
      ply.append("0\n");
      ++vertices_emitted;
    }

    write_file(fn_list, ply.data(), ply.size());
    pcl::PCLPointCloud2 cloud_blob;
    pcl::PLYReader reader;
    reader.read(fn_list, cloud_blob);
    unlink(fn_list);
  }

  return 0;
}