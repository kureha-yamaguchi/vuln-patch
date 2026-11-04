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

// H8: pcl::PLYReader::elementDefinitionCallback — the 'element vertex N' count
// from the header is trusted to size cloud_->data; per-property callbacks then
// write at vertex_count_*point_step + offset assuming vertex_count_ < width.
//
// ANCHOR: feed (data,size) to reader.read(file, cloud) exactly like the
// reference harness, so the recorded PoC reproduces the known crash.
//
// EXPLORE: before that anchored call, synthesise a binary_big_endian PLY whose
// 'element vertex N' count is carved from the fuzz bytes (and left unclamped)
// while the actual body length is owned by the remaining fuzz bytes. This drives
// elementDefinitionCallback with a declared count that need not match the body,
// through readHeader+parse+PolygonMesh entry points the current set does not use.

static void write_file(const char *fn, const uint8_t *buf, size_t n) {
  FILE *fp = fopen(fn, "wb");
  if (!fp) return;
  if (n) fwrite(buf, n, 1, fp);
  fclose(fp);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  char filename[256];
  sprintf(filename, "/tmp/libfuzzer_h8.%d", getpid());

  // ---- EXPLORE: binary_big_endian synthetic header, fuzz-owned vertex count ----
  if (size >= 4) {
    // Carve a 32-bit declared vertex count from the first 4 bytes; leave it
    // completely unconstrained so the fuzzer can make it mismatch the body.
    uint32_t vcount =
        (uint32_t)data[0] | ((uint32_t)data[1] << 8) |
        ((uint32_t)data[2] << 16) | ((uint32_t)data[3] << 24);

    const uint8_t *body = data + 4;
    size_t body_len = size - 4;

    char header[512];
    int hl = snprintf(header, sizeof(header),
        "ply\n"
        "format binary_big_endian 1.0\n"
        "element vertex %u\n"
        "property float x\n"
        "property float y\n"
        "property float z\n"
        "property uchar red\n"
        "property uchar green\n"
        "property uchar blue\n"
        "property uchar alpha\n"
        "end_header\n",
        vcount);

    if (hl > 0 && (size_t)hl < sizeof(header)) {
      size_t total = (size_t)hl + body_len;
      uint8_t *blob = (uint8_t *)malloc(total ? total : 1);
      if (blob) {
        memcpy(blob, header, hl);
        if (body_len) memcpy(blob + hl, body, body_len);
        write_file(filename, blob, total);
        free(blob);

        {
          pcl::PCLPointCloud2 cloud_be;
          pcl::PLYReader reader_be;
          reader_be.read(filename, cloud_be);
        }
        // Drive the same bytes through a second entry point (PolygonMesh path),
        // which also parses the header via parse().
        {
          pcl::PolygonMesh mesh;
          pcl::PLYReader reader_mesh;
          reader_mesh.read(filename, mesh);
        }
        unlink(filename);
      }
    }
  }

  // ---- ANCHOR: feed the raw PoC bytes exactly as the reference harness does ----
  {
    pcl::PCLPointCloud2 cloud_blob;
    pcl::PLYReader reader;
    FILE *fp = fopen(filename, "wb");
    if (!fp)
      return 0;
    if (size) fwrite(data, size, 1, fp);
    fclose(fp);

    reader.read(filename, cloud_blob);
    unlink(filename);
  }

  return 0;
}