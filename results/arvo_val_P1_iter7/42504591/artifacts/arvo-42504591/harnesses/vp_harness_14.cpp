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

// H1: drive parse_scalar_property<float> through the binary_little_endian branch.
//
// The reference harness writes (data,size) verbatim and calls reader.read().
// Here we instead BUILD a binary_little_endian PLY container in the harness:
// a fixed header that forces the binary branch, with the vertex count and the
// property list carved from the fuzz bytes, then splice the remaining fuzz
// bytes in as the raw little-endian binary payload. The fuzzer owns N, the
// number of float properties, and the binary payload length, so it can make
// the number of scalar values actually read from the stream exceed
// vertex_count * point_step -> the unchecked memcpy in
// vertexScalarPropertyCallback<float> overflows cloud_->data.
//
// Route differs from the ascii PoC: format = binary_little_endian_format, so
// parse_scalar_property takes its istream.read() path, a sibling site of the
// same root-cause assumption.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 4)
    return 0;

  // Carve controlling fields from the first bytes.
  // vertex count: give the fuzzer a wide range (0..65535) so it can declare a
  // count that mismatches the binary payload length either way.
  unsigned int vertex_count =
      static_cast<unsigned int>(data[0]) | (static_cast<unsigned int>(data[1]) << 8);

  // number of float properties per vertex: 1..16
  unsigned int nprops = (static_cast<unsigned int>(data[2]) & 0x0F) + 1;

  // Remaining bytes become the raw binary payload (little-endian floats).
  const uint8_t *payload = data + 3;
  size_t payload_len = size - 3;

  // Build the PLY container.
  std::string ply;
  ply += "ply\n";
  ply += "format binary_little_endian 1.0\n";
  ply += "element vertex ";
  ply += std::to_string(vertex_count);
  ply += "\n";

  static const char *names[16] = {
      "x", "y", "z", "nx", "ny", "nz",
      "s0", "s1", "s2", "s3", "s4", "s5",
      "s6", "s7", "s8", "s9"};
  for (unsigned int i = 0; i < nprops; ++i) {
    ply += "property float ";
    ply += names[i];
    ply += "\n";
  }
  ply += "end_header\n";

  // Splice raw binary payload after the header.
  size_t header_len = ply.size();
  std::string full;
  full.reserve(header_len + payload_len);
  full.append(ply);
  full.append(reinterpret_cast<const char *>(payload), payload_len);

  // The library wants a filename; use an in-tmpfs file (fast, library owns nothing).
  char filename[256];
  std::snprintf(filename, sizeof(filename), "/tmp/plyh1.%d", getpid());

  FILE *fp = std::fopen(filename, "wb");
  if (!fp)
    return 0;
  std::fwrite(full.data(), 1, full.size(), fp);
  std::fclose(fp);

  // Drive the binary branch through the full public read() entry point.
  pcl::PCLPointCloud2 cloud_blob;
  pcl::PLYReader reader;
  reader.read(filename, cloud_blob);

  std::unlink(filename);
  return 0;
}