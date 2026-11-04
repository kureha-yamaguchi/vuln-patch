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

// H1: drive the BINARY_LITTLE_ENDIAN branch of
//     pcl::io::ply::ply_parser::parse_scalar_property<float>, which invokes
//     pcl::PLYReader::vertexScalarPropertyCallback<float> with a value read
//     directly from the binary stream. The declared vertex count and property
//     list come from the header; the actual number of scalar values written is
//     driven by the trailing binary payload length and is never re-validated
//     against the allocation.
//
// Route: PLYReader::read(file,cloud) -> readHeader -> parse -> parse_scalar_property
//        (binary_little_endian) -> vertexScalarPropertyCallback<float>
//
// We synthesise a binary_little_endian PLY container in the harness and let the
// fuzzer own the vertex count, the property list, and the trailing raw payload.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 4)
    return 0;

  // Carve controlling fields from the first bytes.
  // vertex count declared in the header (give the fuzzer the whole range).
  uint32_t declared_vertices =
      (uint32_t)data[0] | ((uint32_t)data[1] << 8) |
      ((uint32_t)data[2] << 16) | ((uint32_t)data[3] << 24);

  // number of float properties per vertex (1..8), carved from next byte.
  unsigned nprops = 1;
  size_t off = 4;
  if (off < size) {
    nprops = (data[off] % 8u) + 1u;
    ++off;
  }

  // Remaining bytes become the raw little-endian binary payload spliced after
  // the header. The number of float values parsed is driven purely by this
  // payload length, independent of declared_vertices -> this is exactly the
  // unchecked assumption H1 targets.
  const uint8_t *payload = data + off;
  size_t payload_len = size - off;

  // Build the PLY text header.
  std::string hdr;
  hdr += "ply\n";
  hdr += "format binary_little_endian 1.0\n";
  {
    char line[64];
    snprintf(line, sizeof(line), "element vertex %u\n", declared_vertices);
    hdr += line;
  }
  static const char *names[8] = {"x", "y", "z", "nx", "ny", "nz", "s", "t"};
  for (unsigned i = 0; i < nprops; ++i) {
    hdr += "property float ";
    hdr += names[i];
    hdr += "\n";
  }
  hdr += "end_header\n";

  // Compose the full file: header + raw binary payload.
  std::string full;
  full.reserve(hdr.size() + payload_len);
  full.append(hdr);
  full.append(reinterpret_cast<const char *>(payload), payload_len);

  // Write to a temp file (PLYReader public API reads from a path).
  char filename[256];
  snprintf(filename, sizeof(filename), "/tmp/libfuzzer_ply_bin.%d", (int)getpid());

  FILE *fp = fopen(filename, "wb");
  if (!fp)
    return 0;
  fwrite(full.data(), 1, full.size(), fp);
  fclose(fp);

  pcl::PCLPointCloud2 cloud_blob;
  pcl::PLYReader reader;
  // Public entry point; internally calls readHeader + body parse, driving the
  // binary parse_scalar_property path into vertexScalarPropertyCallback<float>.
  reader.read(filename, cloud_blob);

  unlink(filename);
  return 0;
}