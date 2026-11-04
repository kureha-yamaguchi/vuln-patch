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

// H5: Drive pcl::PLYReader::read (full read path, loadPLYFile) through a PLY
// container that declares LIST properties and MULTIPLE elements (vertex + face),
// so the list-property / multi-element callback path computes write offsets from
// data-stream-driven counts that are not re-validated against the buffer
// allocated from the header-declared element counts.
//
// The header (magic/version/element/property lines) is emitted FIXED here so the
// library takes the list + multi-element branch immediately; the fuzzer owns the
// declared counts (vertex N, face M) and the entire property-value body, giving
// libFuzzer the full range of the controlling fields.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 4)
    return 0;

  // Carve controlling fields from the first bytes: declared vertex count and
  // declared face count. Give libFuzzer the whole range (do not clamp to safe).
  unsigned vcount = static_cast<unsigned>(data[0]) |
                    (static_cast<unsigned>(data[1]) << 8);
  unsigned fcount = static_cast<unsigned>(data[2]) |
                    (static_cast<unsigned>(data[3]) << 8);

  const uint8_t *payload = data + 4;
  size_t payload_size = size - 4;

  // Build the PLY container in-harness: a multi-element layout with a list
  // property so the list / multi-element callback path is exercised.
  char header[512];
  int hlen = snprintf(
      header, sizeof(header),
      "ply\n"
      "format ascii 1.0\n"
      "element vertex %u\n"
      "property float x\n"
      "property float y\n"
      "property float z\n"
      "element face %u\n"
      "property list uchar int vertex_indices\n"
      "end_header\n",
      vcount, fcount);
  if (hlen < 0)
    return 0;
  if (static_cast<size_t>(hlen) >= sizeof(header))
    hlen = static_cast<int>(sizeof(header)) - 1;

  char filename[256];
  snprintf(filename, sizeof(filename), "/tmp/libfuzzer_h5.%d", getpid());

  FILE *fp = fopen(filename, "wb");
  if (!fp)
    return 0;
  fwrite(header, 1, static_cast<size_t>(hlen), fp);
  // Splice the fuzz bytes directly into the data body: these become the
  // whitespace-separated ascii tokens that drive per-element callbacks and list
  // counts. The fuzzer controls how many tokens appear relative to the declared
  // vertex/face counts.
  if (payload_size)
    fwrite(payload, 1, payload_size, fp);
  fclose(fp);

  // Primary route: full read path (readHeader + body parse) via PLYReader::read.
  {
    pcl::PCLPointCloud2 cloud_blob;
    pcl::PLYReader reader;
    reader.read(filename, cloud_blob);
  }

  // Secondary route into the same region: polygon-mesh read, which re-walks the
  // body through the list / face element callbacks a second way. This is a
  // distinct public entry point (loadPLYFile(PolygonMesh)) not driven by the
  // plain PCLPointCloud2 path above.
  {
    pcl::PolygonMesh mesh;
    pcl::io::loadPLYFile(filename, mesh);
  }

  unlink(filename);
  return 0;
}